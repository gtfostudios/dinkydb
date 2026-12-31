# dinky migrate

Applies and verifies ordered SQL migration files against a local `.dinky` database or a remote `dinky serve` instance, recording BLAKE3 file checksums inside the `_dinky_migrations` table. This page covers `dinky migrate` in `dinkydb` v0.4.3.

## Synopsis

```sh
dinky migrate <status | up | verify> (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) --dir <migrations/> [OPTIONS]
```

## Common Examples

Check which migrations are applied, pending, or drifted in a local database:
```sh
dinky migrate status app.dinky --dir migrations/
```

Preview pending migrations without opening the database for writes:
```sh
dinky migrate up app.dinky --dir migrations/ --dry-run
```

Apply all pending migrations to a local database:
```sh
dinky migrate up app.dinky --dir migrations/
```

Verify BLAKE3 checksums against a remote `dinky serve` instance over TCP and emit JSON for CI:
```sh
dinky migrate verify -h 127.0.0.1 -P 3466 -D app -p "$DINKY_PW" --dir migrations/ --json
```

Apply pending migrations over a Unix domain socket:
```sh
dinky migrate up -S /run/dinkydb/dinkydb-rpc.sock -D app --dir migrations/
```

## Options

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `-d, --dir <PATH>` | required | Directory containing `.sql` migration files sorted lexicographically by path. |
| `-h, --host <HOST>` | `127.0.0.1` (when remote mode active) | Remote `dinky serve` host. Activates remote mode. |
| `-P, --port <PORT>` | `3466` (`DEFAULT_DINKY_RPC_PORT`) | Remote `DNKY` RPC port. |
| `-S, --socket <PATH>` | none | Connect to a remote server over a Unix domain socket instead of TCP. |
| `-D, --database <DB>` | none | Target database name on the remote server. |
| `-p, --password <PW>` | none | Password passed when connecting to a database on a remote server. |
| `--dry-run` | `false` | Open local DB read-only and report planned actions without executing SQL or creating `_dinky_migrations`. |
| `--json` | `false` | Emit structured JSON with counts and per-migration status records. Cannot be combined with `--ai`. |
| `--ai` | `false` | Emit `@dinky cmd=migrate` header and TSV `#migrations` rows. Cannot be combined with `--json`. |
| `--top <N>` | `25` | Limit displayed migration rows. |

## Behavior and Edge Cases

- **Migration file naming:** Only regular files with a `.sql` extension (case-insensitive) directly inside `--dir` are loaded. Filenames are split on the first `_` into `(version, name)`; if there is no `_`, the entire stem is used for both fields.
- **Checksum table schema:** `up` creates `_dinky_migrations (version TEXT PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INT NOT NULL)` on first run and stores the full 64-character BLAKE3 hex digest of each file's bytes.
- **Read-only checks:** `status`, `verify`, and `up --dry-run` open local databases read-only. If `_dinky_migrations` does not exist yet, all `.sql` files are reported as `pending`.
- **Drift refusal on `up`:** If any applied migration has a mismatched checksum (`checksum_drift`) or is missing from `--dir` (`missing_file`), `up` refuses to run any pending migrations and exits `1`.
- **Statement splitting:** Each migration script is parsed with `parse_sql` first, then split on top-level `;` characters while respecting single quotes, double quotes, and `--` line comments. Statements execute sequentially, and the migration row is recorded once all statements succeed.
- **Checkpoint on local writes:** After applying one or more migrations locally, `dinky migrate up` checkpoints the database. Remote targets rely on server-side durability.
- **Exit codes:** Returns `0` when `status` succeeds, when `up` succeeds with zero drift, or when `verify` finds zero drift. Returns `1` on errors, drift during `up` or `verify`, missing `--dir`, missing target, or conflicting `--ai`/`--json` flags.
- **Schema inspection pairing:** Use `dinky schema` after running `dinky migrate up` to verify columns, foreign keys, indexes, views, triggers, and the deterministic BLAKE3 schema fingerprint across the same local or remote target.

## Differences from Classic DB Tools

- **Built-in single-binary runner:** Unlike Flyway, Liquibase, or Alembic, `dinky migrate` requires no JVM, Python runtime, or external config file.
- **BLAKE3 integrity verification:** Checksums use BLAKE3 instead of MD5 or SHA-1, and `verify` fails CI immediately on both modified applied scripts and deleted applied files.
- **Forward-only:** `dinky migrate` implements `status`, `up`, and `verify`. There is no built-in `down` rollback runner; pair schema changes with `dinky backup` or `dinky branch commit` before risky migrations.
- **Unified local and remote flags:** The same command targets embedded `.dinky` files or live `dinky serve` instances via `-h`/`-P`/`-S`/`-D`.

## See Also

- [[dinky CLI|dinky-CLI]]
- [[Running dinky serve|Running-dinky-serve]]
- [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]]
- [[dinkysync]]
