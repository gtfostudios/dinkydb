# Companion Wrappers

`dinkydb` ships one compiled `dinky` binary plus 13 multi-call companion commands (`dinkydump`, `dinkyrestore`, `dinkybackup`, `dinkyexport`, `dinkyadmin`, `dinkycheck`, `dinkytop`, `dinkybench`, `dinkydiff`, `dinkykb`, `dinkyd`, `dinkysync`, and `dinkypax`). They provide classic database command ergonomics on `PATH` with zero duplicated binary size and identical `--ai`, `--json`, and exit-code contracts.

## Common Examples

Dump, inspect, and verify a database using the companion commands directly:

```sh
dinkydump app.dinky -o app.sql.zst --ai
dinkycheck app.dinky --ai
dinkydiff old.dinky new.dinky --ai
```

Administer and monitor a running server:

```sh
dinkyadmin -h 127.0.0.1 -P 3466 status --ai
dinkyadmin -h 127.0.0.1 -P 3466 clone-db app app_staging --ai
dinkytop -h 127.0.0.1 -P 3466 --once --ai
```

Start the multi-database daemon via `dinkyd`:

```sh
dinkyd --data-dir /var/lib/dinkydb --rpc-tcp 127.0.0.1:3466 --no-legacy-wire --auto-tune server
```

Check version through any wrapper:

```sh
dinkydump --version
# dinkydump (dinkydb 0.4.3)
```

## Wrapper Reference

| Wrapper | Maps To | Classic Equivalent | Notes |
| :--- | :--- | :--- | :--- |
| [[dinkydump]] | `dinky dump` | `mysqldump`, `pg_dump` | Streaming SQL dump, `--all-databases`, `.zst`/`.gz`, `--dry-run`, `--ai` |
| `dinkyrestore` | `dinky restore` | `pg_restore`, `mysqlimport` | SQL replay and CSV/TSV/NDJSON loader with `--ai` |
| `dinkybackup` | `dinky backup` | `pg_basebackup`, `mariabackup` | Local MVCC snapshot or live remote `DNKY` v2 binary backup |
| `dinkyexport` | `dinky export` | `COPY TO`, `INTO OUTFILE` | Streaming table or query export to CSV, TSV, NDJSON, or SQL |
| [[dinkyadmin]] | `dinky admin` | `mysqladmin` | Remote health, stats, `create-db`, `drop-db`, `clone-db`, `backup-db`, `queries`, `kill` |
| [[dinkycheck]] | `dinky check` | `mysqlcheck`, `pg_amcheck` | Offline BLAKE3 page, superblock, WAL, and B+Tree integrity audit |
| `dinkytop` | `dinky top` | `mytop`, `pg_activity` | Live server telemetry (`--ai` implies `--once`) |
| [[dinkybench]] | `dinky bench` | `pgbench`, `mysqlslap` | Built-in local OLTP read/write micro-benchmark |
| `dinkydiff` | `dinky diff` | `sqldiff` | BLAKE3 `ProllyTree` `O(diff)` schema and row diff |
| [[dinkykb]] | `dinky kb` | Built-in KB engine | Persistent Markdown BM25 knowledge-base indexer and search |
| `dinkyd` | `dinky serve` | `mysqld`, `postgres` | Multi-database SQL and `DNKY` v2 server daemon |
| [[dinkysync]] | `dinky sync` | DinkyDB native | O(diff) BLAKE3 Prolly table and database delta synchronization |
| [[dinkypax]] | `dinky pax` | DinkyDB native | Cold PAX columnar compaction and BRIN/Grafite/learned-index inspection |

Subcommands without a top-level wrapper (`init`, `inspect`, `exec`, `explain`, `schema`, `recover`, `patch`, `branch`, `search`, `index`, `live`, `json`, [[dinky migrate|dinky-migrate]], `vacuum`, `analyze`, `wal`, `kms`, `config`, `ready`, `convert`, `docs`, `mcp`, `completions`) remain under `dinky <subcommand>` to keep `PATH` clean.

## How Multi-Call Dispatch Works

When `dinky` starts, it inspects the filename stem of `argv[0]` (stripping directory separators on Unix or Windows and any `.exe` suffix). If the stem matches a registered alias, `dinky` prepends the corresponding subcommand before parsing flags. Passing `-V` or `--version` as the sole argument prints `<wrapper> (dinkydb <version>)` directly.

On Linux, when `dinkyd` re-execs itself to clamp `MALLOC_ARENA_MAX`, it preserves `argv[0]` via `CommandExt::arg0` so the re-execed process still dispatches into `serve`.

## OS Packaging Differences

| Platform | Installer / Package | Mechanism |
| :--- | :--- | :--- |
| Linux (`.deb` / `.rpm`) | `packaging/nfpm.yaml` | Symlinks in `/usr/bin/<wrapper> -> dinky` (0 extra bytes) |
| Linux (`install-linux.sh`) | `packaging/install-linux.sh` | `ln -sf dinky "$PREFIX/bin/$wrapper"` |
| Windows (PowerShell) | `packaging/windows/install-windows.ps1` | Two-line `<wrapper>.cmd` shims (`"%~dp0dinky.exe" <subcmd> %*`) |
| Windows (Inno Setup) | `packaging/windows/dinkydb-installer.iss` | Same `<wrapper>.cmd` shims created in `{app}\bin` (no symlink privilege required) |

## Shell Completions

`dinky completions <bash|zsh|fish|powershell>` generates tab completions for `dinky`, `dinky-client`, and all 13 companion wrappers:

```sh
dinky completions bash | sudo tee /etc/bash_completion.d/dinky >/dev/null
dinky completions zsh > ~/.zfunc/_dinky
dinky completions fish > ~/.config/fish/completions/dinky.fish
```

## See Also

- [[dinky CLI|dinky-CLI]]
- [[dinkydump]]
- [[dinkyadmin]]
- [[dinkycheck]]
- [[dinkybench]]
- [[dinkysync]]
- [[dinkypax]]
- [[dinky migrate|dinky-migrate]]
- [[dinkykb]]
- [[Dump, Restore, and Export|Dump-Restore-and-Export]]
- [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]]
- [[Running dinky serve|Running-dinky-serve]]
- [Full dinky CLI Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/dinky-cli.md)
