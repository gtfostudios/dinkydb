# Migrating from MySQL and MariaDB

Use this walkthrough to move databases, operational scripts, and PHP 8.5 applications from MySQL or MariaDB onto `dinkydb` v0.4.3. It covers direct wire import (`dinky convert --from-wire`), `mysqldump` replay via `dinkyrestore`, companion command parity, `DNKY` v2 vs legacy SQL v10 wire ports, and switching PHP workloads to the native `dinkydb.so` Zend extension.

## Minimal Working Setup

If you built `dinky` with `--features legacy-wire-import`, pull a database directly from a live MySQL or MariaDB server over Unix socket or TCP:
```sh
cargo build -p dinky-cli --release --features legacy-wire-import
./target/release/dinky convert --from-wire app_db \
  --host 127.0.0.1:3306 --user migrator --password 'secret' \
  --batch-size 5000 --to /var/lib/dinkydb/app_db.dinky
```

With the stock pure-Rust `dinky` binary (default features), dump from MySQL/MariaDB and load into `dinkydb`:
```sh
mysqldump --no-tablespaces --single-transaction --skip-comments app_db > app_db.sql
dinky init /var/lib/dinkydb/app_db.dinky
dinkyrestore /var/lib/dinkydb/app_db.dinky app_db.sql
dinkycheck /var/lib/dinkydb/app_db.dinky
```

## How It Works

### 1. Direct Wire Import vs `mysqldump` Replay

The default `dinky` binary ships without optional legacy importers. Choose the import path that matches your build and operational constraints.

`dinky convert --from-wire` requires compiling with `--features legacy-wire-import`:
```sh
dinky convert --from-wire <db_name> [--socket <PATH> | --host <HOST:PORT>] [--user <USER>] [--password <PW>] [--batch-size <N>] --to <out.dinky> [--config <dinkydb.toml>] [--json | --ai]
```

Either `--socket <PATH>` or `--host <HOST:PORT>` is required (`--host` expects an IP `SocketAddr`, such as `127.0.0.1:3306`). Pass `--user` (defaults to `root`), `--password`, `--batch-size` for chunked ingestion, and `--config` to apply a custom `dinkydb.toml` profile to the destination `.dinky` file.

For stock packages without `legacy-wire-import`, `mysqldump` + `dinkyrestore` is portable and lets you inspect DDL before loading:
```sh
mysqldump --no-tablespaces --single-transaction --skip-comments --complete-insert app_db > app_db.sql
dinkyrestore -S /run/dinkydb/dinkydb-rpc.sock -D app_db app_db.sql
```

You can also load flat files exported via `SELECT ... INTO OUTFILE` using `dinkyrestore --format csv|tsv|ndjson`.

### 2. Command Parity Map (MySQL/MariaDB to `dinkydb`)

`dinky` provides multi-call `argv[0]` wrapper symlinks so existing runbooks and cron jobs map cleanly onto the single `dinky` binary.

| MySQL / MariaDB Tool | `dinkydb` Equivalent | Notes |
| :--- | :--- | :--- |
| `mysqld` / `mariadbd` | `dinkyd` (`dinky serve`) | Shared `FrameBudget` and `SharedCatalog` daemon (`<96 MiB` RSS target across multiple DBs). |
| `mysqldump` / `mariadb-dump` | `dinkydump` (`dinky dump`) | Local or remote SQL dump with streaming `--compress zst\|gz`, `--all-databases`, `--exclude-table`, `--where`, `--drop-table`, `--if-not-exists`, and `--dry-run`. |
| `mysql < dump.sql` | `dinkyrestore` (`dinky restore`) | Replays SQL dumps and streams CSV, TSV, or NDJSON imports. |
| `mysqladmin` | `dinkyadmin` (`dinky admin`) | Daemon ping, status, checkpoint/vacuum/analyze, online backup, and session queries/kill. |
| `mytop` | `dinkytop` (`dinky top`) | Live activity, buffer pool, and query telemetry view. |
| `mysqlcheck` | `dinkycheck` (`dinky check`) | Superblock, BLAKE3 page tag, and catalog integrity checks. |
| `mysql` CLI prompt | `dinky-client` | Interactive SQL REPL for remote sockets or local files (`--file <PATH.dinky>`). |
| `mysqlbackup` / `mariabackup` | `dinkybackup` (`dinky backup`) | Consistent online `.dinky` snapshots. |

### 3. Legacy SQL v10 Wire vs Native `DNKY` v2 Protocol

`dinkydb-server` (`dinkyd` / `dinky serve`) speaks two protocols so existing SQL clients keep working while new clients move to binary framing:

| Aspect | Legacy SQL v10 Wire | Native `DNKY` v2 Wire |
| :--- | :--- | :--- |
| Default TCP port | `3465` | `3466` |
| Default Unix socket | `/run/dinkydb/dinkydb.sock` | `/run/dinkydb/dinkydb-rpc.sock` |
| Framing and integrity | Text-and-packet MySQL v10 protocol | 28-byte BLAKE3-authenticated binary frames, optional LZ4 (`FRAME_FLAG_LZ4`) above 4096 B |
| Result encoding | Row-by-row text or prepared packets | Typed `ColumnarMorsel` lanes with dictionary-deduplicated strings and 37-byte scalar fast path |
| Supported clients | `PDO`/`pdo_mysql`, `mysqli`, `mysql`, BI tools | `dinkydb-wire-client` (Rust) and `dinkydb.so` (`DinkyDb\*` PHP 8.5 extension) |

SQL wire compatibility in `dinkydb-server` intercepts common handshake and introspection commands, including `USE`, `CREATE/DROP DATABASE|SCHEMA`, `SHOW DATABASES|TABLES|FULL TABLES|VARIABLES|STATUS|WARNINGS|COLLATION|COLUMNS|FIELDS`, `DESCRIBE`/`DESC`, `INFORMATION_SCHEMA.TABLES`, `INFORMATION_SCHEMA.COLUMNS`, `VERSION()`, `DATABASE()`, `LAST_INSERT_ID()`, `ROW_COUNT()`, and `@@<var>` probes. Unknown `@@<var>` probes return an empty string so drivers do not abort on connect.

### 4. Upgrading PHP 8.5 Applications to `dinkydb.so`

Keeping `PDO` + `pdo_mysql` over port `3465` or `/run/dinkydb/dinkydb.sock` works during initial migration. Once the database runs cleanly on `dinkydb`, move hot PHP 8.5 NTS FPM workloads to the native Rust Zend extension `dinkydb.so` (`crates/dinkydb-php`, `PHP API 20250925`) over `DNKY` v2.

Enable the extension in `/etc/php/8.5/mods-available/dinkydb.ini`:
```ini
extension=dinkydb.so
dinkydb.max_queries_per_request=0
```

Replace `PDO` boilerplate with the `DinkyDb\*` API (`Client::unix()`, `Client::tcp()`, `Plan`, `Cursor`, `Vector`, `Decimal`, `JsonDoc`):
```php
<?php

declare(strict_types=1);

use DinkyDb\Client;
use DinkyDb\Isolation;

$db = Client::unix('app_db');

// Single-value scalar fast path (37-byte DNKY v2 frame)
$count = (int) $db->value('SELECT COUNT(*) FROM items WHERE tag = ?', ['news']);

// Cached prepared plan with W-TinyLFU eviction
$plan = $db->compile('SELECT id, title FROM items WHERE tenant_id = ? LIMIT 20');
$rows = $plan->all([42]);

// Automatic MVCC conflict retries with decorrelated jitter
$db->transact(function (Client $tx): void {
    $tx->execute('UPDATE accounts SET balance = balance-10 WHERE id = ?', [1]);
    $tx->execute('UPDATE accounts SET balance = balance+10 WHERE id = ?', [2]);
}, Isolation::Snapshot, conflictRetries: 3);
```

Key operational benefits over `pdo_mysql`:
- `dinkydb.so` writes integer, float, boolean, timestamp, and null values straight into 16-byte Zend `zval` slots and refcounts dictionary-deduplicated strings in `ColumnarMorsel` responses.
- `RSHUTDOWN` sends `Opcode::ResetSession` if an uncaught exception or fatal error left a transaction open, keeping persistent FPM workers clean.
- Each worker holds a `CountMinSketch` W-TinyLFU plan cache (`256` entries default) and optional `BinaryFuse8` negative lookup filters (`registerNegativeFilter()` / `mightContainKey()`).
- In ARM64 benchmarks (`dinkydb 0.4.2`, PHP 8.5.4 NTS), scalar lookups ran `3.55x` faster (`7.02x` with `BinaryFuse8`), 1-row 18-column fetches ran `3.97x` faster, 1,000-row feed scans used `42.2%` less PHP RAM, and top-20 `VECTOR(768)` ranking ran `5.86x` faster than `PDO` + `pdo_mysql`.

If you run PHP-FPM under AppArmor, grant `mr` on `/usr/lib/php/20250925/dinkydb.so` and `rw` on `/run/dinkydb/dinkydb-rpc.sock`.

### 5. Cutover and Rollback Sequence

1. Run `dinkyd` alongside MySQL/MariaDB on its default ports (`3465` / `3466`) with zero port conflict against `3306`.
2. Import data via `dinky convert --from-wire` or `mysqldump` + `dinkyrestore`, then run `dinkycheck` and `dinky analyze`.
3. Point staging traffic at port `3465` (legacy SQL v10) or `dinkydb.so` on `/run/dinkydb/dinkydb-rpc.sock` (`DNKY` v2).
4. Monitor `dinkytop` and `dinkyadmin` for latency, memory budget, and checkpoint health.
5. Keep MySQL/MariaDB stopped in standby for rollback during the initial soak window before decommissioning.

## Common Pitfalls

Missing `legacy-wire-import` feature error: stock `dinky` builds reject `--from-wire` with `convert error: legacy importers are optional compile-time features (--features legacy-file-import,legacy-wire-import)`. Rebuild with `--features legacy-wire-import` or use `mysqldump` + `dinkyrestore`.

Passing a hostname instead of an IP address to `--host`: `run_import_wire` parses `--host` as a `SocketAddr` (`<IP:PORT>`, such as `127.0.0.1:3306`), not a DNS hostname. Resolve hostnames first or use `--socket`.

MySQL-specific DDL in `mysqldump` output: table options such as `ENGINE=InnoDB`, `AUTO_INCREMENT=123`, `DEFAULT CHARSET=utf8mb4`, and `COLLATE=...` are accepted and ignored by the parser. Strip `LOCK TABLES` and `UNLOCK TABLES`, which fail replay. Keep standard SQL types and constraints.

Mixing `dinkydb.so` namespace with `PDO`: `dinkydb.so` exposes `DinkyDb\*` classes with zero `PDO`, `PDOStatement`, or `mysqli` aliases. Keep `pdo_mysql` for legacy code paths until callers are updated.

Forgetting `--socket` permissions for `php8.5-fpm`: `dinkydb-rpc.sock` typically uses mode `0660`. Add the PHP-FPM user to the `dinkydb` group (and update AppArmor if active) before restarting FPM.

`--ai` and `--json` with `dinkydump` stdout: structured receipt flags (`--ai`, `--json`) require `-o <path>` or `--dry-run` so metadata is not mixed into raw SQL output.

## See Also

- [[Home]]
- [[SQL Dialect Compatibility Matrix|SQL-Dialect-Compatibility-Matrix]]
- [[Utility, Admin, and EXPLAIN|SQL-Utility-Admin-and-EXPLAIN]]
- [[dinky CLI|dinky-CLI]]
- [[Companion Wrappers|Companion-Wrappers]]
- [[Dump, Restore, and Export|Dump-Restore-and-Export]]
- [[Running dinky serve|Running-dinky-serve]]
- [[PHP and FFI Bindings|PHP-and-FFI-Bindings]]
- [[dinky-client]]
- [docs/php-extension.md](https://github.com/gtfostudios/dinkydb/blob/main/docs/php-extension.md)
- [COMPATIBILITY.md](https://github.com/gtfostudios/dinkydb/blob/main/COMPATIBILITY.md)
