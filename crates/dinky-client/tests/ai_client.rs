#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn client_bin() -> &'static str {
    env!("CARGO_BIN_EXE_dinky-client")
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dinky-client-ai-it-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn dinky_client_ai_mode_sql_script_meta_and_errors() {
    let dir = temp_dir("e2e");
    let db_path = dir.join("client.dinky");
    let sql_path = dir.join("query.sql");

    // 1. Create and populate table via `-e` with `--ai`.
    let setup = Command::new(client_bin())
        .args([
            "--file",
            db_path.to_str().unwrap(),
            "--ai",
            "-e",
            "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT); INSERT INTO notes VALUES (1, 'a\tb\nc'), (2, NULL), (3, 'ok');",
        ])
        .output()
        .unwrap();
    assert!(
        setup.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let out = String::from_utf8(setup.stdout).unwrap();
    assert!(out.contains("@dinky-client "), "out={out}");
    assert!(out.contains("affected=3"), "out={out}");

    // 2. `-e` with `--ai --top 2` => header + `#rows[2/3]` + sanitized cells + `> omitted=1`.
    let sel = Command::new(client_bin())
        .args([
            "--file",
            db_path.to_str().unwrap(),
            "--ai",
            "--top",
            "2",
            "-e",
            "SELECT id, body FROM notes ORDER BY id;",
        ])
        .output()
        .unwrap();
    assert!(sel.status.success());
    let stdout = String::from_utf8(sel.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines[0].starts_with("@dinky-client rows=3 cols=2 ms="));
    assert_eq!(lines[1], "#rows[2/3]\tid\tbody");
    assert_eq!(lines[2], "1\ta b c");
    assert_eq!(lines[3], "2\t-");
    assert_eq!(lines[4], "> omitted=1 next=\"--top 3\"");
    assert!(!stdout.contains('\x1b'));

    // 3. `-f` script with `--format ai --top 0` => all rows, no omitted line.
    fs::write(&sql_path, "SELECT id, body FROM notes ORDER BY id;\n").unwrap();
    let script = Command::new(client_bin())
        .args([
            "--file",
            db_path.to_str().unwrap(),
            "--format",
            "ai",
            "--top",
            "0",
            "-f",
            sql_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(script.status.success());
    let stdout = String::from_utf8(script.stdout).unwrap();
    assert!(stdout.contains("#rows[3/3]\tid\tbody"));
    assert!(stdout.contains("3\tok\n"));
    assert!(!stdout.contains("> omitted="));

    // 4. 0-row query => affirmative 1-line receipt.
    let zero = Command::new(client_bin())
        .args([
            "--file",
            db_path.to_str().unwrap(),
            "--ai",
            "-e",
            "SELECT id, body FROM notes WHERE id = 999;",
        ])
        .output()
        .unwrap();
    assert!(zero.status.success());
    let stdout = String::from_utf8(zero.stdout).unwrap();
    assert!(stdout.starts_with("@dinky-client rows=0 cols=2 ms="));
    assert_eq!(stdout.lines().count(), 1);

    // 5. Meta-command `\dt` in `--ai` mode.
    let dt = Command::new(client_bin())
        .args(["--file", db_path.to_str().unwrap(), "--ai", "-e", "\\dt"])
        .output()
        .unwrap();
    assert!(dt.status.success());
    let stdout = String::from_utf8(dt.stdout).unwrap();
    assert!(stdout.starts_with("@dinky-client rows=1 cols=1 ms="));
    assert!(stdout.contains("#rows[1/1]\ttable\nnotes\n"));

    // 6. SQL error in `--ai` mode => `!err dinky-client:` on stderr.
    let bad = Command::new(client_bin())
        .args([
            "--file",
            db_path.to_str().unwrap(),
            "--ai",
            "-e",
            "SELECT FROM NOPE;",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let stderr = String::from_utf8(bad.stderr).unwrap();
    assert!(stderr.starts_with("!err dinky-client: "), "stderr={stderr}");

    // 7. Conflicting `--ai --format json` => `!err dinky-client:` on stderr.
    let conflict = Command::new(client_bin())
        .args([
            "--file",
            db_path.to_str().unwrap(),
            "--ai",
            "--format",
            "json",
            "-e",
            "SELECT 1;",
        ])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    let stderr = String::from_utf8(conflict.stderr).unwrap();
    assert!(stderr.starts_with("!err dinky-client: "), "stderr={stderr}");

    // 8. Existing `--format json` remains strict JSON and untouched.
    let json = Command::new(client_bin())
        .args([
            "--file",
            db_path.to_str().unwrap(),
            "--format",
            "json",
            "-e",
            "SELECT id FROM notes WHERE id = 1;",
        ])
        .output()
        .unwrap();
    assert!(json.status.success());
    let stdout = String::from_utf8(json.stdout).unwrap();
    assert!(stdout.trim_start().starts_with('['));
    assert!(stdout.contains("\"id\": 1"));

    let _ = fs::remove_dir_all(&dir);
}
