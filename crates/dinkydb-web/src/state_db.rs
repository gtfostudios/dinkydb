//! Persistent hub state stored in embedded `dinkydb` (`<data-dir>/hub_state.dinky`, `0o600` perms).
//!
//! Stores saved server/file profiles (never passwords!), SQL snippets (seeded with 4 starter
//! snippets on first init), query history, and UI preferences.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use dinkydb::{Database, DinkyConfig, DurabilityMode, NamedProfile};
use dinkydb_sec::random_token_b64url;

use crate::types::{HistoryItemDto, SavedProfileDto, SnippetDto};

const HUB_STATE_FILE: &str = "hub_state.dinky";
const TABLE_PROFILES: &str = "profiles";
const TABLE_SNIPPETS: &str = "snippets";
const TABLE_HISTORY: &str = "history";
const TABLE_PREFS: &str = "prefs";
const KEY_SEEDED_V1: &[u8] = b"snippets_seeded_v1";
const MAX_HISTORY_ENTRIES: usize = 500;

/// Thread-safe handle to `<data-dir>/hub_state.dinky`.
pub struct HubStateDb {
    path: PathBuf,
    db: Mutex<Database>,
}

impl HubStateDb {
    /// Opens or initializes `<data-dir>/hub_state.dinky`, applies `0o600` file permissions on Unix,
    /// and seeds 4 starter SQL snippets on first initialization.
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| format!("failed creating data dir: {e}"))?;
        let path = data_dir.join(HUB_STATE_FILE);
        let mut cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
        cfg.durability = DurabilityMode::CheckpointSync;
        cfg.buffer_pool_mib = 4;

        let db = Database::open(&path, cfg)
            .map_err(|e| format!("failed opening hub state '{}': {e}", path.display()))?;
        for tbl in [TABLE_PROFILES, TABLE_SNIPPETS, TABLE_HISTORY, TABLE_PREFS] {
            db.create_table(tbl)
                .map_err(|e| format!("failed initializing hub state table '{tbl}': {e}"))?;
        }

        enforce_private_perms(&path);
        let wal_path = wal_path_for(&path);
        if wal_path.exists() {
            enforce_private_perms(&wal_path);
        }

        let store = Self {
            path,
            db: Mutex::new(db),
        };
        store.seed_starter_snippets_if_needed()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn seed_starter_snippets_if_needed(&self) -> Result<(), String> {
        let db = self.db.lock().unwrap();
        let already_seeded = db
            .run_tx(4, |tx| tx.get(TABLE_PREFS, KEY_SEEDED_V1))
            .map_err(|e| e.to_string())?
            .is_some();
        if already_seeded {
            return Ok(());
        }
        let now = unix_now_secs();
        let starters = [
            (
                "starter-databases",
                "List Databases & Storage",
                "SHOW DATABASES;",
            ),
            (
                "starter-tables",
                "List Tables in Active DB",
                "SHOW FULL TABLES;",
            ),
            (
                "starter-processlist",
                "Inspect Active Sessions",
                "SHOW PROCESSLIST;",
            ),
            (
                "starter-status",
                "Server Telemetry Counters",
                "SHOW GLOBAL STATUS;",
            ),
        ];
        db.run_tx(4, |tx| {
            for (id, title, sql) in &starters {
                let dto = SnippetDto {
                    id: (*id).to_string(),
                    title: (*title).to_string(),
                    sql: (*sql).to_string(),
                    database: None,
                    updated_at: now,
                };
                let bytes = serde_json::to_vec(&dto).unwrap_or_default();
                tx.put(TABLE_SNIPPETS, id.as_bytes(), &bytes)?;
            }
            tx.put(TABLE_PREFS, KEY_SEEDED_V1, b"1")?;
            Ok(())
        })
        .map_err(|e| e.to_string())?;
        let _ = db.checkpoint();
        enforce_private_perms(&self.path);
        Ok(())
    }

    // ------------------------------------------------------------------
    // Profiles (passwords are NEVER persisted)
    // ------------------------------------------------------------------

    pub fn list_profiles(&self) -> Result<Vec<SavedProfileDto>, String> {
        let db = self.db.lock().unwrap();
        let hi = vec![0xFFu8; 128];
        let kvs = db
            .run_tx(4, |tx| tx.scan_range(TABLE_PROFILES, &[], &hi))
            .map_err(|e| e.to_string())?;
        let mut out: Vec<SavedProfileDto> = kvs
            .into_iter()
            .filter_map(|(_, v)| serde_json::from_slice::<SavedProfileDto>(&v).ok())
            .collect();
        out.sort_by_key(|a| a.name.to_ascii_lowercase());
        Ok(out)
    }

    pub fn get_profile(&self, id: &str) -> Result<Option<SavedProfileDto>, String> {
        let db = self.db.lock().unwrap();
        let raw = db
            .run_tx(4, |tx| tx.get(TABLE_PROFILES, id.as_bytes()))
            .map_err(|e| e.to_string())?;
        Ok(raw.and_then(|v| serde_json::from_slice::<SavedProfileDto>(&v).ok()))
    }

    pub fn save_profile(&self, mut profile: SavedProfileDto) -> Result<SavedProfileDto, String> {
        if profile.id.trim().is_empty() {
            profile.id = format!("prof_{}", random_token_b64url(12));
        }
        let bytes = serde_json::to_vec(&profile).map_err(|e| e.to_string())?;
        let db = self.db.lock().unwrap();
        db.run_tx(4, |tx| {
            tx.put(TABLE_PROFILES, profile.id.as_bytes(), &bytes)
        })
        .map_err(|e| e.to_string())?;
        let _ = db.checkpoint();
        Ok(profile)
    }

    pub fn delete_profile(&self, id: &str) -> Result<bool, String> {
        let db = self.db.lock().unwrap();
        let existed = db
            .run_tx(4, |tx| {
                let had = tx.get(TABLE_PROFILES, id.as_bytes())?.is_some();
                if had {
                    tx.delete(TABLE_PROFILES, id.as_bytes())?;
                }
                Ok(had)
            })
            .map_err(|e| e.to_string())?;
        let _ = db.checkpoint();
        Ok(existed)
    }

    // ------------------------------------------------------------------
    // SQL Snippets
    // ------------------------------------------------------------------

    pub fn list_snippets(&self) -> Result<Vec<SnippetDto>, String> {
        let db = self.db.lock().unwrap();
        let hi = vec![0xFFu8; 128];
        let kvs = db
            .run_tx(4, |tx| tx.scan_range(TABLE_SNIPPETS, &[], &hi))
            .map_err(|e| e.to_string())?;
        let mut out: Vec<SnippetDto> = kvs
            .into_iter()
            .filter_map(|(_, v)| serde_json::from_slice::<SnippetDto>(&v).ok())
            .collect();
        out.sort_by(|a, b| {
            b.updated_at.cmp(&a.updated_at).then_with(|| {
                a.title
                    .to_ascii_lowercase()
                    .cmp(&b.title.to_ascii_lowercase())
            })
        });
        Ok(out)
    }

    pub fn save_snippet(
        &self,
        id: Option<String>,
        title: String,
        sql: String,
        database: Option<String>,
    ) -> Result<SnippetDto, String> {
        let snippet = SnippetDto {
            id: id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("snip_{}", random_token_b64url(12))),
            title,
            sql,
            database,
            updated_at: unix_now_secs(),
        };
        let bytes = serde_json::to_vec(&snippet).map_err(|e| e.to_string())?;
        let db = self.db.lock().unwrap();
        db.run_tx(4, |tx| {
            tx.put(TABLE_SNIPPETS, snippet.id.as_bytes(), &bytes)
        })
        .map_err(|e| e.to_string())?;
        let _ = db.checkpoint();
        Ok(snippet)
    }

    pub fn delete_snippet(&self, id: &str) -> Result<bool, String> {
        let db = self.db.lock().unwrap();
        let existed = db
            .run_tx(4, |tx| {
                let had = tx.get(TABLE_SNIPPETS, id.as_bytes())?.is_some();
                if had {
                    tx.delete(TABLE_SNIPPETS, id.as_bytes())?;
                }
                Ok(had)
            })
            .map_err(|e| e.to_string())?;
        let _ = db.checkpoint();
        Ok(existed)
    }

    // ------------------------------------------------------------------
    // Query History
    // ------------------------------------------------------------------

    pub fn append_history(&self, mut item: HistoryItemDto) -> Result<HistoryItemDto, String> {
        let now_ms = unix_now_ms();
        if item.id.is_empty() {
            // Lexicographically sortable descending key via inverted timestamp prefix.
            item.id = format!("{:016x}_{}", now_ms, random_token_b64url(6));
        }
        if item.ran_at == 0 {
            item.ran_at = (now_ms / 1000) as i64;
        }
        let bytes = serde_json::to_vec(&item).map_err(|e| e.to_string())?;
        let db = self.db.lock().unwrap();
        db.run_tx(4, |tx| {
            tx.put(TABLE_HISTORY, item.id.as_bytes(), &bytes)?;
            let hi = vec![0xFFu8; 128];
            let all = tx.scan_range(TABLE_HISTORY, &[], &hi)?;
            if all.len() > MAX_HISTORY_ENTRIES {
                let drop_count = all.len() - MAX_HISTORY_ENTRIES;
                for (old_k, _) in all.into_iter().take(drop_count) {
                    tx.delete(TABLE_HISTORY, &old_k)?;
                }
            }
            Ok(())
        })
        .map_err(|e| e.to_string())?;
        let _ = db.checkpoint();
        Ok(item)
    }

    pub fn list_history(
        &self,
        limit: usize,
        query: Option<&str>,
    ) -> Result<Vec<HistoryItemDto>, String> {
        let limit = limit.clamp(1, 500);
        let q = query
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let db = self.db.lock().unwrap();
        let hi = vec![0xFFu8; 128];
        let kvs = db
            .run_tx(4, |tx| tx.scan_range(TABLE_HISTORY, &[], &hi))
            .map_err(|e| e.to_string())?;
        let mut out: Vec<HistoryItemDto> = kvs
            .into_iter()
            .rev()
            .filter_map(|(_, v)| serde_json::from_slice::<HistoryItemDto>(&v).ok())
            .filter(|item| match &q {
                None => true,
                Some(needle) => {
                    item.sql.to_ascii_lowercase().contains(needle)
                        || item.database.to_ascii_lowercase().contains(needle)
                        || item.conn_name.to_ascii_lowercase().contains(needle)
                }
            })
            .take(limit)
            .collect();
        // Ensure newest-first ordering.
        out.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(out)
    }

    pub fn clear_history(&self) -> Result<(), String> {
        let db = self.db.lock().unwrap();
        db.run_tx(4, |tx| {
            let hi = vec![0xFFu8; 128];
            let all = tx.scan_range(TABLE_HISTORY, &[], &hi)?;
            for (k, _) in all {
                tx.delete(TABLE_HISTORY, &k)?;
            }
            Ok(())
        })
        .map_err(|e| e.to_string())?;
        let _ = db.checkpoint();
        Ok(())
    }
}

fn wal_path_for(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".wal");
    PathBuf::from(os)
}

fn enforce_private_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_state_persists_profiles_snippets_and_history_with_private_perms() {
        let dir = std::env::temp_dir().join(format!(
            "dinkydb-web-state-test-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = fs::remove_dir_all(&dir);

        {
            let st = HubStateDb::open(&dir).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(st.path()).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            // First init seeds 4 starter snippets.
            let snippets = st.list_snippets().unwrap();
            assert_eq!(snippets.len(), 4);

            let saved = st
                .save_profile(SavedProfileDto {
                    id: String::new(),
                    name: "Edge Node".into(),
                    kind: "remote".into(),
                    host: Some("127.0.0.1".into()),
                    port: Some(3466),
                    path: None,
                    username: Some("admin".into()),
                    database: Some("app".into()),
                    tls: true,
                    pinned_sha256: Some("abcd".into()),
                    read_only: false,
                })
                .unwrap();
            assert!(!saved.id.is_empty());

            st.append_history(HistoryItemDto {
                id: String::new(),
                conn_name: "Edge Node".into(),
                database: "app".into(),
                sql: "SELECT 1".into(),
                elapsed_ms: 2,
                rows_or_affected: 1,
                ok: true,
                error: None,
                ran_at: 0,
            })
            .unwrap();
        }

        // Re-open and confirm persistence without re-seeding duplicates.
        {
            let st = HubStateDb::open(&dir).unwrap();
            assert_eq!(st.list_snippets().unwrap().len(), 4);
            let profs = st.list_profiles().unwrap();
            assert_eq!(profs.len(), 1);
            assert_eq!(profs[0].name, "Edge Node");
            let hist = st.list_history(10, Some("SELECT")).unwrap();
            assert_eq!(hist.len(), 1);
            assert_eq!(hist[0].sql, "SELECT 1");
            st.clear_history().unwrap();
            assert!(st.list_history(10, None).unwrap().is_empty());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
