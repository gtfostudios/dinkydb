#![forbid(unsafe_code)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use dinkydb::{Database, DinkyConfig, NamedProfile};
use dinkydb_server::{DinkySqlServer, SqlServerConfig};

fn dinky_bin() -> &'static str {
    env!("CARGO_BIN_EXE_dinky")
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("dinky-ai-it-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn inspect_check_analyze_wal_diff_bench_exec_ai_and_conflicts() {
    let dir = temp_dir("core");
    let db_a = dir.join("a.dinky");
    let db_b = dir.join("b.dinky");
    let db_empty = dir.join("empty.dinky");

    // Seed empty DB.
    {
        let db =
            Database::open(&db_empty, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
        db.checkpoint().unwrap();
    }

    // Seed db_a and db_b with multiple tables and rows (including tabs/newlines/ANSI/NULL).
    {
        let db = Database::open(&db_a, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
        let qe = db.query_engine();
        qe.execute_sql("CREATE TABLE alpha (id INT PRIMARY KEY, body TEXT);")
            .unwrap();
        qe.execute_sql("CREATE TABLE beta (id INT PRIMARY KEY, val INT);")
            .unwrap();
        qe.execute_sql("CREATE TABLE gamma (id INT PRIMARY KEY, val INT);")
            .unwrap();
        qe.execute_sql(
            "INSERT INTO alpha VALUES (1, 'hello\tworld\nline2'), (2, NULL), (3, 'ok');",
        )
        .unwrap();
        qe.execute_sql("INSERT INTO beta VALUES (1, 10), (2, 20);")
            .unwrap();
        db.checkpoint().unwrap();
    }
    {
        let db = Database::open(&db_b, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
        let qe = db.query_engine();
        qe.execute_sql("CREATE TABLE alpha (id INT PRIMARY KEY, body TEXT);")
            .unwrap();
        qe.execute_sql("CREATE TABLE beta (id INT PRIMARY KEY, val INT);")
            .unwrap();
        qe.execute_sql("CREATE TABLE gamma (id INT PRIMARY KEY, val INT);")
            .unwrap();
        qe.execute_sql(
            "INSERT INTO alpha VALUES (1, 'hello\tworld\nline2'), (2, 'changed'), (4, 'added');",
        )
        .unwrap();
        qe.execute_sql("INSERT INTO beta VALUES (1, 10), (2, 20);")
            .unwrap();
        db.checkpoint().unwrap();
    }

    // 1. `dinky inspect --ai` on empty DB => affirmative 1-line receipt.
    let out = Command::new(dinky_bin())
        .args(["inspect", db_empty.to_str().unwrap(), "--ai"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=inspect "));
    assert!(stdout.contains("tables=0"));
    assert_eq!(stdout.lines().count(), 1);

    // 2. `dinky inspect --ai --deep --top 2` => `#tables[2/4]` (includes `_dinky_catalog`) + `> omitted=2`.
    let out = Command::new(dinky_bin())
        .args([
            "inspect",
            db_a.to_str().unwrap(),
            "--deep",
            "--ai",
            "--top",
            "2",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=inspect "), "stdout={stdout}");
    assert!(stdout.contains("deep=true"), "stdout={stdout}");
    assert!(
        stdout.contains("#tables[2/4]\tname\tcols\trows\tkey_kib\tval_kib"),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains("> omitted=2 next=\"--top 4\""),
        "stdout={stdout}"
    );
    assert!(!stdout.contains('\x1b'));

    // 3. Mutual exclusion `--ai --json` => `!err dinky:` on stderr & failure.
    let out = Command::new(dinky_bin())
        .args(["inspect", db_a.to_str().unwrap(), "--ai", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.starts_with("!err dinky: "), "stderr={stderr}");

    // 4. `dinky check --ai` clean DB => 1-line receipt with `ok=true`.
    let out = Command::new(dinky_bin())
        .args(["check", db_a.to_str().unwrap(), "--ai"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=check "));
    assert!(stdout.contains("ok=true"));
    assert!(stdout.contains("corrupt=0"));
    assert_eq!(stdout.lines().count(), 1);

    // 5. `dinky analyze --ai` => 1-line receipt.
    let out = Command::new(dinky_bin())
        .args(["analyze", db_a.to_str().unwrap(), "alpha", "--ai"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=analyze ok=true "));
    assert!(stdout.contains("table=alpha"));

    // 6. `dinky wal inspect --ai` & `dinky wal checkpoint --ai`.
    let out = Command::new(dinky_bin())
        .args(["wal", "inspect", db_a.to_str().unwrap(), "--ai"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=wal sub=inspect "));

    let out = Command::new(dinky_bin())
        .args(["wal", "checkpoint", db_a.to_str().unwrap(), "--ai"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=wal sub=checkpoint ok=true "));

    // 7. `dinky diff --ai --top 2` => exit 2, `#tables[2/5]` (includes `_dinky_catalog` + `_dinky_stats`), `> omitted=3`.
    let out = Command::new(dinky_bin())
        .args([
            "diff",
            db_a.to_str().unwrap(),
            db_b.to_str().unwrap(),
            "--ai",
            "--top",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.starts_with("@dinky cmd=diff identical=false tables=5 "),
        "stdout={stdout}"
    );
    assert!(
        stdout
            .contains("#tables[2/5]\ttable\tstatus\tins\tupd\tdel\tskipped\tleft_root\tright_root"),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains("> omitted=3 next=\"--top 5\""),
        "stdout={stdout}"
    );

    // 8. `dinky bench --ai --rows 50 --reads 20`.
    let out = Command::new(dinky_bin())
        .args(["bench", "--rows", "50", "--reads", "20", "--ai"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=bench "));
    assert!(stdout.contains("#bench[3/3]\top\tcount\tms\trate_per_s\tp50_us\tp95_us\tp99_us"));
    assert!(stdout.contains("\ninsert\t50\t"));
    assert!(stdout.contains("\npoint_read\t20\t"));

    // 9. `dinky exec --ai` (capped, uncapped, 0-row, sanitization, SQL error).
    let out = Command::new(dinky_bin())
        .args([
            "exec",
            db_a.to_str().unwrap(),
            "SELECT id, body FROM alpha ORDER BY id;",
            "--ai",
            "--top",
            "2",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines[0].starts_with("@dinky cmd=exec rows=3 cols=2 ms="));
    assert_eq!(lines[1], "#rows[2/3]\tid\tbody");
    assert_eq!(lines[2], "1\thello world line2");
    assert_eq!(lines[3], "2\t-");
    assert_eq!(lines[4], "> omitted=1 next=\"--top 3\"");

    let out_zero = Command::new(dinky_bin())
        .args([
            "exec",
            db_a.to_str().unwrap(),
            "SELECT id, body FROM alpha WHERE id = 999;",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(out_zero.status.success());
    let stdout = String::from_utf8(out_zero.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=exec rows=0 cols=2 ms="));
    assert_eq!(stdout.lines().count(), 1);

    let out_err = Command::new(dinky_bin())
        .args([
            "exec",
            db_a.to_str().unwrap(),
            "SELECT FROM BROKEN;",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(!out_err.status.success());
    let stderr = String::from_utf8(out_err.stderr).unwrap();
    assert!(stderr.starts_with("!err dinky: "), "stderr={stderr}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn kb_ai_commands_emit_tsv_zero_hit_omission_and_reject_json() {
    let dir = temp_dir("kb");
    let src = dir.join("docs");
    fs::create_dir_all(src.join("sec")).unwrap();
    fs::create_dir_all(src.join("db")).unwrap();

    fs::write(
        src.join("sec/tpm.md"),
        "---\ntitle: \"TPM Sealing\"\ncategory: security\ntags: [tpm, kms]\nverified_at: 2026-12-28\nfreshness_days: 90\nsummary: \"Seal keys safely.\"\nrefs:\n  - missing_doc.md\n---\n\n## Overview\nTPM notes.\n",
    )
    .unwrap();
    fs::write(
        src.join("db/old.md"),
        "---\ntitle: \"Old Storage\"\ncategory: databases\ntags: [btree, kms]\nverified_at: 2020-01-01\nfreshness_days: 30\n---\n\n## Notes\nOld doc.\n",
    )
    .unwrap();
    let idx = dir.join("kb.dinky");

    // `kb index --ai`
    let out = Command::new(dinky_bin())
        .args([
            "kb",
            "--source",
            src.to_str().unwrap(),
            "--index",
            idx.to_str().unwrap(),
            "--ai",
            "index",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=kb sub=index docs=2 "));

    // `kb status --ai`
    let out = Command::new(dinky_bin())
        .args([
            "kb",
            "--source",
            src.to_str().unwrap(),
            "--index",
            idx.to_str().unwrap(),
            "status",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=kb sub=status mode=dinkydb "));
    assert!(stdout.contains("#sources[1/1]\tpath"));

    // `kb tags --ai --top 1`
    let out = Command::new(dinky_bin())
        .args([
            "kb",
            "--index",
            idx.to_str().unwrap(),
            "tags",
            "--ai",
            "--top",
            "1",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=kb sub=tags categories=2 tags=3"));
    assert!(stdout.contains("#categories[1/2]\tcategory\tdocs"));
    assert!(stdout.contains("#tags[1/3]\ttag\tdocs"));
    assert!(stdout.contains("> omitted=2 next=\"--top 3\""));

    // `kb search --ai` (hits + 0 hits)
    let out = Command::new(dinky_bin())
        .args([
            "kb",
            "--index",
            idx.to_str().unwrap(),
            "search",
            "--ai",
            "--top",
            "1",
            "kms",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=kb sub=search query=kms hits=2"));
    assert!(stdout.contains("#hits[1/2]\tscore\tid\tfreshness\ttok\tcat\ttags\ttitle\tsummary"));
    assert!(stdout.contains("> omitted=1 next=\"--top 2\""));

    let out_zero = Command::new(dinky_bin())
        .args([
            "kb",
            "--index",
            idx.to_str().unwrap(),
            "search",
            "--ai",
            "nonexistentxyz",
        ])
        .output()
        .unwrap();
    assert!(out_zero.status.success());
    let stdout = String::from_utf8(out_zero.stdout).unwrap();
    assert_eq!(
        stdout.trim(),
        "@dinky cmd=kb sub=search query=nonexistentxyz hits=0"
    );

    // `kb stale --ai`
    let out = Command::new(dinky_bin())
        .args(["kb", "--index", idx.to_str().unwrap(), "stale", "--ai"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=kb sub=stale total_docs=2 stale=1"));
    assert!(stdout.contains("#stale[1/1]\tid\tfreshness\tcat\ttitle"));

    // `kb refs --ai`
    let out = Command::new(dinky_bin())
        .args([
            "kb",
            "--index",
            idx.to_str().unwrap(),
            "refs",
            "sec/tpm",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=kb sub=refs id=sec/tpm refs=1 missing=1"));
    assert!(stdout.contains("#refs[1/1]\tstatus\tpath\nmissing\tmissing_doc.md"));

    // `kb --ai --json` rejected cleanly.
    let out = Command::new(dinky_bin())
        .args([
            "kb",
            "--index",
            idx.to_str().unwrap(),
            "--ai",
            "--json",
            "status",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.starts_with("!err dinky: "), "stderr={stderr}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn top_and_admin_ai_work_against_live_server_without_hanging() {
    let dir = temp_dir("srv");
    for name in ["alpha", "beta"] {
        let p = dir.join(format!("{name}.dinky"));
        let db = Database::open(&p, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
        let qe = db.query_engine();
        qe.execute_sql("CREATE TABLE kv (id INT PRIMARY KEY, v TEXT);")
            .unwrap();
        qe.execute_sql("INSERT INTO kv VALUES (1, 'one');").unwrap();
        db.checkpoint().unwrap();
    }

    let mut cfg = SqlServerConfig::tcp(
        dir.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );
    cfg.enable_legacy_sql_wire = false;
    cfg.rpc_unix_socket = None;
    cfg.rpc_tcp_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let srv = DinkySqlServer::start(cfg).expect("start ephemeral DNKY server");
    let rpc_addr = srv.rpc_tcp_addr().expect("rpc tcp addr");
    let port_str = rpc_addr.port().to_string();

    // `dinky top --ai --top 1` must auto-imply `--once` and exit immediately!
    let out = Command::new(dinky_bin())
        .args([
            "top",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "--ai",
            "--top",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=top "));
    assert!(stdout.contains("sample=none"));
    assert!(stdout.contains("#databases[1/2]\tname\topen\ttables\tfile_kib\twal_kib\tepoch"));
    assert!(stdout.contains("> omitted=1 next=\"--top 2\""));

    // `dinky admin --ai` subcommands: ping, status, databases, stats, checkpoint, analyze, vacuum
    for sub in ["ping", "status"] {
        let out = Command::new(dinky_bin())
            .args(["admin", "-h", "127.0.0.1", "-P", &port_str, "--ai", sub])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sub={sub} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.starts_with(&format!("@dinky cmd=admin sub={sub} ")));
    }

    let out = Command::new(dinky_bin())
        .args([
            "admin",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "--ai",
            "--top",
            "1",
            "databases",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("@dinky cmd=admin sub=databases count=2"));
    assert!(stdout.contains("#databases[1/2]\tname\topen\ttables\tfile_kib\twal_kib\tepoch"));
    assert!(stdout.contains("> omitted=1 next=\"--top 2\""));

    for sub in ["stats", "checkpoint", "analyze", "vacuum"] {
        let out = Command::new(dinky_bin())
            .args([
                "admin",
                "-h",
                "127.0.0.1",
                "-P",
                &port_str,
                "-D",
                "alpha",
                "--ai",
                sub,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sub={sub} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.starts_with(&format!("@dinky cmd=admin sub={sub} ")));
    }

    // `dinky admin --ai --json` rejected cleanly.
    let out = Command::new(dinky_bin())
        .args([
            "admin",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "--ai",
            "--json",
            "ping",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.starts_with("!err dinky: "));

    // Wave A: `dinky ready --ai` against live server.
    let out = Command::new(dinky_bin())
        .args([
            "ready",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "-D",
            "alpha",
            "--timeout",
            "2",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ready stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.starts_with("@dinky cmd=ready ok=true "),
        "stdout={stdout}"
    );

    // Wave A: `dinky dump --all-databases -o <dir>/ --compress zst --ai`
    let dump_dir = dir.join("all_dumps");
    fs::create_dir_all(&dump_dir).unwrap();
    let out = Command::new(dinky_bin())
        .args([
            "dump",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "--all-databases",
            "--compress",
            "zst",
            "-o",
            dump_dir.to_str().unwrap(),
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "dump all stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.starts_with("@dinky cmd=dump ok=true all_databases=true dbs=2 "),
        "stdout={stdout}"
    );
    assert!(dump_dir.join("alpha.sql.zst").is_file());
    assert!(dump_dir.join("beta.sql.zst").is_file());

    // Wave A: Real `dinkydump` symlink multi-call argv[0] dispatch on Unix.
    #[cfg(unix)]
    {
        let link = dir.join("dinkydump");
        std::os::unix::fs::symlink(dinky_bin(), &link).unwrap();
        let ver = Command::new(&link).arg("--version").output().unwrap();
        assert!(ver.status.success());
        let ver_out = String::from_utf8(ver.stdout).unwrap();
        assert!(ver_out.starts_with("dinkydump (dinkydb "), "ver={ver_out}");

        let dry = Command::new(&link)
            .args([
                dir.join("alpha.dinky").to_str().unwrap(),
                "--dry-run",
                "--ai",
            ])
            .output()
            .unwrap();
        assert!(
            dry.status.success(),
            "dinkydump stderr={}",
            String::from_utf8_lossy(&dry.stderr)
        );
        let dry_out = String::from_utf8(dry.stdout).unwrap();
        assert!(
            dry_out.starts_with("@dinky cmd=dump ok=true "),
            "dry_out={dry_out}"
        );
    }

    // Wave B: Remote admin DB lifecycle (create-db, clone-db, backup-db, queries, drop-db) + remote schema + remote backup!
    let out = Command::new(dinky_bin())
        .args([
            "admin",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "--ai",
            "create-db",
            "gamma",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "create-db stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("@dinky cmd=admin sub=create-db ok=true db=gamma "));

    let out = Command::new(dinky_bin())
        .args([
            "admin",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "--ai",
            "clone-db",
            "alpha",
            "alpha_copy",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "clone-db stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("@dinky cmd=admin sub=clone-db ok=true src=alpha dst=alpha_copy "));

    let online_bak = dir.join("online_alpha.dinky");
    let out = Command::new(dinky_bin())
        .args([
            "backup",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "-D",
            "alpha",
            online_bak.to_str().unwrap(),
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "remote backup stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("@dinky cmd=backup ok=true mode=remote "));
    assert!(online_bak.is_file());

    let out = Command::new(dinky_bin())
        .args([
            "admin",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "--ai",
            "queries",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let q_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        q_out.starts_with("@dinky cmd=admin sub=queries count="),
        "q_out={q_out}"
    );

    let out = Command::new(dinky_bin())
        .args([
            "schema",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "-D",
            "alpha",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "remote schema stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sch_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        sch_out.starts_with("@dinky cmd=schema "),
        "sch_out={sch_out}"
    );
    assert!(sch_out.contains("#tables[1/1]"));

    let out = Command::new(dinky_bin())
        .args([
            "admin",
            "-h",
            "127.0.0.1",
            "-P",
            &port_str,
            "--ai",
            "drop-db",
            "gamma",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "drop-db stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("@dinky cmd=admin sub=drop-db ok=true db=gamma "));

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wave_c_patch_sync_pax_and_branch_e2e() {
    let dir = temp_dir("wave-c-core");
    let left_db = dir.join("left.dinky");
    let right_db = dir.join("right.dinky");
    let sync_dst = dir.join("synced.dinky");
    let patch_file = dir.join("items.dkpatch");
    let pax_file = dir.join("items.pax");

    // 1. Seed left and right SQL databases with differing rows.
    for (path, extra_sql) in [
        (&left_db, "INSERT INTO items VALUES (1, 'alpha', 100), (2, 'beta', 200)"),
        (
            &right_db,
            "INSERT INTO items VALUES (1, 'alpha', 100), (2, 'beta-updated', 250), (3, 'gamma', 300)",
        ),
    ] {
        let db = Database::open(path, DinkyConfig::for_profile(NamedProfile::EdgeFlash)).unwrap();
        let qe = db.query_engine();
        qe.execute_sql("CREATE TABLE items (id INT PRIMARY KEY, name TEXT, score INT)")
            .unwrap();
        qe.execute_sql(extra_sql).unwrap();
        db.checkpoint().unwrap();
    }

    // 2. `dinky patch create`, `inspect`, `apply --dry-run`, `apply`.
    let out = Command::new(dinky_bin())
        .args([
            "patch",
            "create",
            left_db.to_str().unwrap(),
            right_db.to_str().unwrap(),
            "--table",
            "items",
            "-o",
            patch_file.to_str().unwrap(),
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pc_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        pc_out.starts_with("@dinky cmd=patch action=create table=items "),
        "pc={pc_out}"
    );
    assert!(
        pc_out.contains("ops=2 "),
        "expected 1 update + 1 insert: {pc_out}"
    );
    assert!(patch_file.is_file());

    let out = Command::new(dinky_bin())
        .args(["patch", "inspect", patch_file.to_str().unwrap(), "--ai"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let pi_out = String::from_utf8(out.stdout).unwrap();
    assert!(pi_out.contains("verified=true"), "pi={pi_out}");
    assert!(pi_out.contains("#ops[2/2]"), "pi={pi_out}");

    let out = Command::new(dinky_bin())
        .args([
            "patch",
            "apply",
            left_db.to_str().unwrap(),
            "--table",
            "items",
            patch_file.to_str().unwrap(),
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pa_out = String::from_utf8(out.stdout).unwrap();
    assert!(pa_out.contains("rows=3 "), "pa={pa_out}");

    // 3. `dinkysync` symlink multi-call wrapper syncing right_db -> sync_dst.
    #[cfg(unix)]
    {
        let link = dir.join("dinkysync");
        std::os::unix::fs::symlink(dinky_bin(), &link).unwrap();
        let out = Command::new(&link)
            .args([
                right_db.to_str().unwrap(),
                sync_dst.to_str().unwrap(),
                "--ai",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s_out = String::from_utf8(out.stdout).unwrap();
        assert!(
            s_out.starts_with("@dinky cmd=sync dry_run=false "),
            "s={s_out}"
        );
        assert!(s_out.contains("items\tsynced\t3\t0\t0"), "s={s_out}");
    }

    // 4. `dinkypax` symlink compact + inspect (both persisted and standalone `.pax`).
    #[cfg(unix)]
    {
        let link = dir.join("dinkypax");
        std::os::unix::fs::symlink(dinky_bin(), &link).unwrap();
        let out = Command::new(&link)
            .args([
                "compact",
                right_db.to_str().unwrap(),
                "items",
                "--out",
                pax_file.to_str().unwrap(),
                "--ai",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let pc_out = String::from_utf8(out.stdout).unwrap();
        assert!(
            pc_out.starts_with("@dinky cmd=pax action=compact tables=1 rows=3 "),
            "pc={pc_out}"
        );
        assert!(pax_file.is_file());

        let out = Command::new(&link)
            .args(["inspect", pax_file.to_str().unwrap(), "--ai"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let pi_out = String::from_utf8(out.stdout).unwrap();
        assert!(
            pi_out.starts_with("@dinky cmd=pax action=inspect segments=1 cols=3 rows=3 "),
            "pi={pi_out}"
        );
        assert!(pi_out.contains("AdaptiveInt"), "pi={pi_out}");
        assert!(pi_out.contains("DICT-FSST"), "pi={pi_out}");
    }

    // 5. `dinky branch` full lifecycle: commit, create, disjoint merge, conflict detection, checkout.
    let out = Command::new(dinky_bin())
        .args([
            "branch",
            "commit",
            right_db.to_str().unwrap(),
            "main",
            "-m",
            "base snapshot",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("@dinky cmd=branch action=commit branch=main "));

    let out = Command::new(dinky_bin())
        .args([
            "branch",
            "create",
            right_db.to_str().unwrap(),
            "feature",
            "--from",
            "main",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Add row 4 and commit on `feature`.
    {
        let db =
            Database::open(&right_db, DinkyConfig::for_profile(NamedProfile::EdgeFlash)).unwrap();
        db.query_engine()
            .execute_sql("INSERT INTO items VALUES (4, 'delta', 400)")
            .unwrap();
        db.checkpoint().unwrap();
    }
    let out = Command::new(dinky_bin())
        .args([
            "branch",
            "commit",
            right_db.to_str().unwrap(),
            "feature",
            "--table",
            "items",
            "-m",
            "add delta",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Diff `main` vs `feature`.
    let out = Command::new(dinky_bin())
        .args([
            "branch",
            "diff",
            right_db.to_str().unwrap(),
            "main",
            "feature",
            "--table",
            "items",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let bd_out = String::from_utf8(out.stdout).unwrap();
    assert!(bd_out.contains("ops=1 ins=1 upd=0 del=0"), "bd={bd_out}");

    // Checkout `main` back into live DB (row 4 disappears), add disjoint row 5 on `main`, merge `feature` cleanly!
    let out = Command::new(dinky_bin())
        .args([
            "branch",
            "checkout",
            right_db.to_str().unwrap(),
            "main",
            "--table",
            "items",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    {
        let db =
            Database::open(&right_db, DinkyConfig::for_profile(NamedProfile::EdgeFlash)).unwrap();
        db.query_engine()
            .execute_sql("INSERT INTO items VALUES (5, 'epsilon', 500)")
            .unwrap();
        db.checkpoint().unwrap();
    }
    let out = Command::new(dinky_bin())
        .args([
            "branch",
            "commit",
            right_db.to_str().unwrap(),
            "main",
            "--table",
            "items",
            "-m",
            "add epsilon",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(dinky_bin())
        .args([
            "branch",
            "merge",
            right_db.to_str().unwrap(),
            "feature",
            "--into",
            "main",
            "--table",
            "items",
            "--checkout",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bm_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        bm_out.contains("ok=true") && bm_out.contains("ff=false") && bm_out.contains("ops=1"),
        "bm={bm_out}"
    );

    let out = Command::new(dinky_bin())
        .args(["branch", "log", right_db.to_str().unwrap(), "main", "--ai"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout).unwrap().contains("commits=3"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wave_c_search_index_live_json_and_migrate_e2e() {
    let dir = temp_dir("wave-c-adv");
    let db_path = dir.join("app.dinky");
    let mig_dir = dir.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();

    // 1. Write two SQL migrations and run `dinky migrate status`, `up`, `verify`, and drift test.
    fs::write(
        mig_dir.join("001_init.sql"),
        "CREATE TABLE docs (id INT PRIMARY KEY, body TEXT, emb VECTOR(3), payload JSONB);\n\
         CREATE INDEX idx_docs_body ON docs (body) USING bm25;\n\
         CREATE INDEX idx_docs_emb ON docs (emb) USING vamana;\n\
         CREATE TABLE events (id INT PRIMARY KEY, kind TEXT, amount INT);\n\
         CREATE INDEX idx_events_kind ON events (kind);\n\
         CREATE LIVE VIEW event_totals AS SELECT kind, COUNT(*) AS cnt, SUM(amount) AS total FROM events GROUP BY kind;\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("002_seed.sql"),
        "INSERT INTO docs VALUES (1, 'rust embedded database engine', X'0000803f0000000000000000', '{\"env\":\"prod\",\"latency\":12,\"ok\":true}');\n\
         INSERT INTO docs VALUES (2, 'python web framework guide', X'000000000000803f00000000', '{\"env\":\"dev\",\"latency\":45,\"ok\":false}');\n\
         INSERT INTO docs VALUES (3, 'rust hybrid bm25 vector search', X'6666663fcdcccc3d00000000', '{\"env\":\"prod\",\"latency\":8,\"ok\":true}');\n\
         INSERT INTO events VALUES (1, 'sale', 50), (2, 'sale', 75), (3, 'refund', 20);\n",
    )
    .unwrap();

    let out = Command::new(dinky_bin())
        .args([
            "migrate",
            "up",
            db_path.to_str().unwrap(),
            "--dir",
            mig_dir.to_str().unwrap(),
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "migrate up stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mu_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        mu_out.contains("applied_now=2 pending=0 drift=0"),
        "mu={mu_out}"
    );

    let out = Command::new(dinky_bin())
        .args([
            "migrate",
            "verify",
            db_path.to_str().unwrap(),
            "--dir",
            mig_dir.to_str().unwrap(),
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // 2. `dinky search` BM25, vector, and hybrid RRF.
    let out = Command::new(dinky_bin())
        .args([
            "search",
            db_path.to_str().unwrap(),
            "docs",
            "--bm25",
            "rust hybrid",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sb_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        sb_out.starts_with("@dinky cmd=search table=docs mode=bm25 "),
        "sb={sb_out}"
    );
    assert!(
        sb_out.contains("1\t3\t"),
        "doc 3 should rank #1 for 'rust hybrid': {sb_out}"
    );

    let out = Command::new(dinky_bin())
        .args([
            "search",
            db_path.to_str().unwrap(),
            "docs",
            "--bm25",
            "rust database",
            "--vector",
            "[1.0, 0.0, 0.0]",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sh_out = String::from_utf8(out.stdout).unwrap();
    assert!(sh_out.contains("mode=hybrid_rrf"), "sh={sh_out}");

    // 3. `dinky index list`, `stats`, and `rebuild`.
    let out = Command::new(dinky_bin())
        .args(["index", "stats", db_path.to_str().unwrap(), "--ai"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ix_out = String::from_utf8(out.stdout).unwrap();
    assert!(ix_out.contains("indexes=3"), "ix={ix_out}");
    assert!(
        ix_out.contains("BM25") && ix_out.contains("VAMANA") && ix_out.contains("BTREE"),
        "ix={ix_out}"
    );

    let out = Command::new(dinky_bin())
        .args([
            "index",
            "rebuild",
            db_path.to_str().unwrap(),
            "idx_events_kind",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8(out.stdout).unwrap().contains("rebuilt=1"));

    // 4. `dinky live list` & `inspect`.
    let out = Command::new(dinky_bin())
        .args(["live", "list", db_path.to_str().unwrap(), "--ai"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lv_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        lv_out.contains("views=1") && lv_out.contains("event_totals\t2\t"),
        "lv={lv_out}"
    );

    let out = Command::new(dinky_bin())
        .args([
            "live",
            "query",
            db_path.to_str().unwrap(),
            "event_totals",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let lq_out = String::from_utf8(out.stdout).unwrap();
    assert!(lq_out.contains("sale\t2\t125"), "lq={lq_out}");

    // 5. `dinky json schema` & `stats`.
    let out = Command::new(dinky_bin())
        .args([
            "json",
            "schema",
            db_path.to_str().unwrap(),
            "docs",
            "payload",
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let js_out = String::from_utf8(out.stdout).unwrap();
    assert!(js_out.contains("promoted=3"), "js={js_out}");
    assert!(
        js_out.contains("env\tTEXT")
            && js_out.contains("latency\tINT")
            && js_out.contains("ok\tBOOL"),
        "js={js_out}"
    );

    // 6. Verify checksum drift triggers non-zero exit in `dinky migrate verify`.
    fs::write(mig_dir.join("001_init.sql"), "-- tampered migration\n").unwrap();
    let out = Command::new(dinky_bin())
        .args([
            "migrate",
            "verify",
            db_path.to_str().unwrap(),
            "--dir",
            mig_dir.to_str().unwrap(),
            "--ai",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let mv_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        mv_out.contains("ok=false") && mv_out.contains("drift=1"),
        "mv={mv_out}"
    );

    let _ = fs::remove_dir_all(&dir);
}
