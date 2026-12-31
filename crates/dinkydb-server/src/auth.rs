//! Multi-user Argon2id authentication and per-database RBAC store (`#![forbid(unsafe_code)]`).
//!
//! Persists user accounts inside `<data_dir>/_dinky_auth.dinky` (KV table `_dinky_users`),
//! opened lazily on first write if absent so servers that do not configure multi-user auth
//! preserve zero extra files and exact backward compatibility with `--password` / open trust.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use dinkydb::{decode_row, encode_row, Database, DinkyConfig, NamedProfile, Value};
use dinkydb_client::{AuthSessionInfo, UserInfo, UserRole};
use dinkydb_sec::{hash_argon2id, verify_argon2id};

use crate::ServerError;

/// Reserved internal database stem storing `_dinky_users` (hidden from user `SHOW DATABASES`).
pub const AUTH_DB_NAME: &str = "_dinky_auth";
/// System table name inside `_dinky_auth.dinky`.
pub const USERS_TABLE: &str = "_dinky_users";
const MAX_USERNAME_LEN: usize = 64;

#[derive(Debug, Clone)]
struct UserRecord {
    username: String,
    password_hash: String,
    role: UserRole,
    databases: Vec<String>,
    created_at: i64,
    updated_at: i64,
}

impl UserRecord {
    fn to_info(&self) -> UserInfo {
        UserInfo {
            username: self.username.clone(),
            role: self.role,
            databases: self.databases.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    fn to_session_info(&self) -> AuthSessionInfo {
        AuthSessionInfo {
            username: self.username.clone(),
            role: self.role,
            databases: self.databases.clone(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        encode_row(&[
            Value::Text(self.username.clone()),
            Value::Text(self.password_hash.clone()),
            Value::Text(self.role.as_str().to_string()),
            Value::Text(self.databases.join(",")),
            Value::Int(self.created_at),
            Value::Int(self.updated_at),
        ])
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let vals = decode_row(bytes).ok()?;
        if vals.len() < 6 {
            return None;
        }
        let Value::Text(username) = &vals[0] else {
            return None;
        };
        let Value::Text(password_hash) = &vals[1] else {
            return None;
        };
        let Value::Text(role_str) = &vals[2] else {
            return None;
        };
        let Value::Text(dbs_csv) = &vals[3] else {
            return None;
        };
        let Value::Int(created_at) = vals[4] else {
            return None;
        };
        let Value::Int(updated_at) = vals[5] else {
            return None;
        };
        let role = UserRole::parse_str(role_str)?;
        let databases = normalize_databases(
            dbs_csv
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string),
        );
        Some(Self {
            username: username.clone(),
            password_hash: password_hash.clone(),
            role,
            databases,
            created_at,
            updated_at,
        })
    }
}

/// Authenticated principal and ACL set attached to a live client session.
#[derive(Debug, Clone)]
pub struct SessionPrincipal {
    pub username: String,
    pub role: UserRole,
    pub databases: Vec<String>,
    pub authenticated: bool,
}

impl SessionPrincipal {
    /// Open-trust or bootstrap admin principal (`*` grants).
    pub fn admin(username: impl Into<String>, authenticated: bool) -> Self {
        Self {
            username: username.into(),
            role: UserRole::Admin,
            databases: vec!["*".to_string()],
            authenticated,
        }
    }

    /// Unauthenticated placeholder prior to `Authenticate` or `SelectDb`.
    pub fn unauthenticated() -> Self {
        Self {
            username: String::new(),
            role: UserRole::ReadOnly,
            databases: Vec::new(),
            authenticated: false,
        }
    }

    /// Builds an authenticated principal from a verified [`AuthSessionInfo`].
    pub fn from_auth_info(info: AuthSessionInfo) -> Self {
        Self {
            username: info.username,
            role: info.role,
            databases: info.databases,
            authenticated: true,
        }
    }

    #[inline]
    pub fn is_admin(&self) -> bool {
        self.authenticated && self.role.is_admin()
    }

    #[inline]
    pub fn can_write(&self) -> bool {
        self.authenticated && self.role.can_write()
    }

    /// Returns `true` if this principal may access `db_lower`.
    pub fn can_access_db(&self, db_lower: &str) -> bool {
        if !self.authenticated {
            return false;
        }
        if self.databases.iter().any(|d| d == "*") {
            return true;
        }
        let target = db_lower.to_ascii_lowercase();
        self.databases.iter().any(|d| d == &target)
    }
}

/// Persistent + in-memory Argon2id user registry backed by `<data_dir>/_dinky_auth.dinky`.
pub struct AuthStore {
    auth_db_path: PathBuf,
    db_handle: Mutex<Option<Database>>,
    users: RwLock<BTreeMap<String, UserRecord>>,
}

impl AuthStore {
    /// Opens an existing `_dinky_auth.dinky` store if present, or initializes an empty lazy store.
    pub fn open(data_dir: &Path) -> Result<Self, ServerError> {
        let auth_db_path = data_dir.join(format!("{AUTH_DB_NAME}.dinky"));
        let mut loaded = BTreeMap::new();
        let db_opt = if auth_db_path.is_file() {
            let db = open_auth_db(&auth_db_path)?;
            let hi = vec![0xFFu8; 256];
            if db.table_names().iter().any(|t| t == USERS_TABLE) {
                let kvs = db.run_tx(8, |tx| tx.scan_range(USERS_TABLE, &[], &hi))?;
                for (_k, v) in kvs {
                    if let Some(rec) = UserRecord::decode(&v) {
                        loaded.insert(rec.username.to_ascii_lowercase(), rec);
                    }
                }
            }
            Some(db)
        } else {
            None
        };

        Ok(Self {
            auth_db_path,
            db_handle: Mutex::new(db_opt),
            users: RwLock::new(loaded),
        })
    }

    /// Returns `true` if at least one user account exists in `_dinky_users`.
    pub fn has_users(&self) -> bool {
        !self.users.read().unwrap().is_empty()
    }

    /// Returns all users sorted by username (hashes omitted).
    pub fn list_users(&self) -> Vec<UserInfo> {
        self.users
            .read()
            .unwrap()
            .values()
            .map(UserRecord::to_info)
            .collect()
    }

    /// Verifies `(username, password)` against stored Argon2id PHC hashes.
    pub fn verify_user(&self, username: &str, password: &str) -> Option<AuthSessionInfo> {
        let key = username.trim().to_ascii_lowercase();
        let rec = self.users.read().unwrap().get(&key).cloned()?;
        if verify_argon2id(password, &rec.password_hash) {
            Some(rec.to_session_info())
        } else {
            None
        }
    }

    /// Creates a new user with an Argon2id password hash and persists to `_dinky_auth.dinky`.
    pub fn create_user(
        &self,
        username: &str,
        password: &str,
        role: UserRole,
        databases: Vec<String>,
        if_not_exists: bool,
    ) -> Result<(), String> {
        let clean_user = validate_username(username)?;
        if password.is_empty() {
            return Err("password must not be empty".into());
        }
        let mut dbs = normalize_databases(databases);
        if role == UserRole::Admin && dbs.is_empty() {
            dbs.push("*".to_string());
        }

        // Hash outside the write lock because Argon2id is intentionally CPU/memory-intensive.
        let phc = hash_argon2id(password).map_err(|e| format!("Argon2id hash failed: {e}"))?;
        let now = unix_now_secs();

        let mut db_guard = self.db_handle.lock().unwrap();
        let mut users = self.users.write().unwrap();
        if users.contains_key(&clean_user) {
            if if_not_exists {
                return Ok(());
            }
            return Err(format!("User '{clean_user}' already exists"));
        }

        let rec = UserRecord {
            username: clean_user.clone(),
            password_hash: phc,
            role,
            databases: dbs,
            created_at: now,
            updated_at: now,
        };
        persist_put(&self.auth_db_path, &mut db_guard, &clean_user, &rec)?;
        users.insert(clean_user, rec);
        Ok(())
    }

    /// Drops an existing user account and persists the deletion.
    pub fn drop_user(&self, username: &str, if_exists: bool) -> Result<(), String> {
        let clean_user = validate_username(username)?;
        let mut db_guard = self.db_handle.lock().unwrap();
        let mut users = self.users.write().unwrap();
        if !users.contains_key(&clean_user) {
            if if_exists {
                return Ok(());
            }
            return Err(format!("User '{clean_user}' does not exist"));
        }
        persist_delete(&self.auth_db_path, &mut db_guard, &clean_user)?;
        users.remove(&clean_user);
        Ok(())
    }

    /// Rotates a user's password with a fresh Argon2id hash and salt.
    pub fn set_password(&self, username: &str, new_password: &str) -> Result<(), String> {
        let clean_user = validate_username(username)?;
        if new_password.is_empty() {
            return Err("new password must not be empty".into());
        }
        let phc = hash_argon2id(new_password).map_err(|e| format!("Argon2id hash failed: {e}"))?;
        let now = unix_now_secs();

        let mut db_guard = self.db_handle.lock().unwrap();
        let mut users = self.users.write().unwrap();
        let Some(existing) = users.get(&clean_user).cloned() else {
            return Err(format!("User '{clean_user}' does not exist"));
        };
        let mut updated = existing;
        updated.password_hash = phc;
        updated.updated_at = now;
        persist_put(&self.auth_db_path, &mut db_guard, &clean_user, &updated)?;
        users.insert(clean_user, updated);
        Ok(())
    }

    /// Replaces a user's database grants and optionally updates their role.
    pub fn update_grants(
        &self,
        username: &str,
        role: Option<UserRole>,
        databases: Vec<String>,
    ) -> Result<(), String> {
        let clean_user = validate_username(username)?;
        let dbs = normalize_databases(databases);
        let now = unix_now_secs();

        let mut db_guard = self.db_handle.lock().unwrap();
        let mut users = self.users.write().unwrap();
        let Some(existing) = users.get(&clean_user).cloned() else {
            return Err(format!("User '{clean_user}' does not exist"));
        };
        let mut updated = existing;
        if let Some(r) = role {
            updated.role = r;
        }
        updated.databases = dbs;
        updated.updated_at = now;
        persist_put(&self.auth_db_path, &mut db_guard, &clean_user, &updated)?;
        users.insert(clean_user, updated);
        Ok(())
    }

    /// Alters a user's password and/or role (`ALTER USER`).
    pub fn alter_user(
        &self,
        username: &str,
        new_password: Option<&str>,
        new_role: Option<UserRole>,
    ) -> Result<(), String> {
        let clean_user = validate_username(username)?;
        let new_phc = match new_password {
            Some("") => return Err("new password must not be empty".into()),
            Some(pw) => Some(hash_argon2id(pw).map_err(|e| format!("Argon2id hash failed: {e}"))?),
            None => None,
        };
        let now = unix_now_secs();

        let mut db_guard = self.db_handle.lock().unwrap();
        let mut users = self.users.write().unwrap();
        let Some(existing) = users.get(&clean_user).cloned() else {
            return Err(format!("User '{clean_user}' does not exist"));
        };
        let mut updated = existing;
        if let Some(phc) = new_phc {
            updated.password_hash = phc;
        }
        if let Some(r) = new_role {
            updated.role = r;
        }
        updated.updated_at = now;
        persist_put(&self.auth_db_path, &mut db_guard, &clean_user, &updated)?;
        users.insert(clean_user, updated);
        Ok(())
    }

    /// Grants access to `db_target` (`*` or specific database name) and updates role if provided.
    pub fn grant_db(
        &self,
        username: &str,
        role: Option<UserRole>,
        db_target: &str,
    ) -> Result<(), String> {
        let clean_user = validate_username(username)?;
        let target = normalize_db_grant(db_target)?;
        let now = unix_now_secs();

        let mut db_guard = self.db_handle.lock().unwrap();
        let mut users = self.users.write().unwrap();
        let Some(existing) = users.get(&clean_user).cloned() else {
            return Err(format!("User '{clean_user}' does not exist"));
        };
        let mut updated = existing;
        if let Some(r) = role {
            updated.role = r;
        }
        if target == "*" {
            updated.databases = vec!["*".to_string()];
        } else if !updated.databases.iter().any(|d| d == "*" || d == &target) {
            updated.databases.push(target);
            updated.databases.sort();
            updated.databases.dedup();
        }
        updated.updated_at = now;
        persist_put(&self.auth_db_path, &mut db_guard, &clean_user, &updated)?;
        users.insert(clean_user, updated);
        Ok(())
    }

    /// Revokes access to `db_target` (`*` clears all grants).
    pub fn revoke_db(&self, username: &str, db_target: &str) -> Result<(), String> {
        let clean_user = validate_username(username)?;
        let target = normalize_db_grant(db_target)?;
        let now = unix_now_secs();

        let mut db_guard = self.db_handle.lock().unwrap();
        let mut users = self.users.write().unwrap();
        let Some(existing) = users.get(&clean_user).cloned() else {
            return Err(format!("User '{clean_user}' does not exist"));
        };
        let mut updated = existing;
        if target == "*" {
            updated.databases.clear();
        } else {
            updated.databases.retain(|d| d != &target);
        }
        updated.updated_at = now;
        persist_put(&self.auth_db_path, &mut db_guard, &clean_user, &updated)?;
        users.insert(clean_user, updated);
        Ok(())
    }
}

/// Validates and normalizes a username (`[a-zA-Z0-9_.-]{1,64}` -> lowercase).
pub fn validate_username(raw: &str) -> Result<String, String> {
    let trimmed = raw
        .trim()
        .trim_matches('\'')
        .trim_matches('"')
        .trim_matches('`');
    // Strip optional MySQL-style `@'host'` suffix so `'alice'@'%'` works ergonomically.
    let base = trimmed
        .split_once('@')
        .map(|(u, _)| u.trim().trim_matches('\'').trim_matches('"').trim_matches('`'))
        .unwrap_or(trimmed);
    if base.is_empty()
        || base.len() > MAX_USERNAME_LEN
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!("Invalid username '{raw}'"));
    }
    Ok(base.to_ascii_lowercase())
}

fn normalize_db_grant(raw: &str) -> Result<String, String> {
    let cleaned = raw
        .trim()
        .trim_end_matches(".*")
        .trim_matches('`')
        .trim_matches('"')
        .trim_matches('\'');
    if cleaned == "*" {
        return Ok("*".to_string());
    }
    if cleaned.is_empty()
        || cleaned.len() > 64
        || !cleaned
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("Invalid database grant target '{raw}'"));
    }
    Ok(cleaned.to_ascii_lowercase())
}

fn normalize_databases(iter: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut set = BTreeSet::new();
    for raw in iter {
        let trimmed = raw
            .trim()
            .trim_end_matches(".*")
            .trim_matches('`')
            .trim_matches('"')
            .trim_matches('\'');
        if trimmed == "*" {
            return vec!["*".to_string()];
        }
        if !trimmed.is_empty() {
            set.insert(trimmed.to_ascii_lowercase());
        }
    }
    set.into_iter().collect()
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn open_auth_db(path: &Path) -> Result<Database, ServerError> {
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.buffer_pool_mib = 2;
    let db = Database::open(path, cfg)?;
    if !db.table_names().iter().any(|t| t == USERS_TABLE) {
        db.create_table(USERS_TABLE)?;
    }
    Ok(db)
}

fn ensure_auth_db<'a>(path: &Path, slot: &'a mut Option<Database>) -> Result<&'a Database, String> {
    if slot.is_none() {
        let db = open_auth_db(path).map_err(|e| format!("failed opening auth store: {e}"))?;
        *slot = Some(db);
    }
    Ok(slot.as_ref().expect("initialized auth db"))
}

fn persist_put(
    path: &Path,
    slot: &mut Option<Database>,
    key: &str,
    rec: &UserRecord,
) -> Result<(), String> {
    let db = ensure_auth_db(path, slot)?;
    let encoded = rec.encode();
    db.run_tx(8, |tx| tx.put(USERS_TABLE, key.as_bytes(), &encoded))
        .map_err(|e| format!("failed persisting user '{key}': {e}"))?;
    let _ = db.checkpoint();
    Ok(())
}

fn persist_delete(path: &Path, slot: &mut Option<Database>, key: &str) -> Result<(), String> {
    let db = ensure_auth_db(path, slot)?;
    db.run_tx(8, |tx| tx.delete(USERS_TABLE, key.as_bytes()))
        .map_err(|e| format!("failed deleting user '{key}': {e}"))?;
    let _ = db.checkpoint();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_store_persists_argon2id_users_and_reloads() {
        let dir = std::env::temp_dir().join(format!(
            "dinky_auth_store_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        {
            let store = AuthStore::open(&dir).unwrap();
            assert!(!store.has_users());
            store
                .create_user(
                    "alice",
                    "s3cr3t!",
                    UserRole::Admin,
                    vec!["*".into()],
                    false,
                )
                .unwrap();
            store
                .create_user(
                    "bob",
                    "readonly-pw",
                    UserRole::ReadOnly,
                    vec!["app".into()],
                    false,
                )
                .unwrap();
            assert!(store.has_users());
            assert!(store.verify_user("alice", "s3cr3t!").is_some());
            assert!(store.verify_user("alice", "wrong").is_none());

            store.set_password("bob", "rotated-pw").unwrap();
            assert!(store.verify_user("bob", "readonly-pw").is_none());
            assert!(store.verify_user("bob", "rotated-pw").is_some());

            store.grant_db("bob", Some(UserRole::ReadWrite), "logs").unwrap();
            let info = store.verify_user("bob", "rotated-pw").unwrap();
            assert_eq!(info.role, UserRole::ReadWrite);
            assert_eq!(info.databases, vec!["app".to_string(), "logs".to_string()]);
        }

        // Reload from disk to verify persistence.
        let reloaded = AuthStore::open(&dir).unwrap();
        assert_eq!(reloaded.list_users().len(), 2);
        let bob = reloaded.verify_user("bob", "rotated-pw").unwrap();
        assert_eq!(bob.role, UserRole::ReadWrite);
        assert_eq!(bob.databases, vec!["app".to_string(), "logs".to_string()]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
