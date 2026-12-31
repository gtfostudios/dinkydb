# Running dinky serve

This guide covers deploying `dinky serve` as a multi-database daemon under systemd, choosing between `DNKY` v2 and legacy SQL wire listeners, monitoring with `dinky admin` and `dinky top`, and managing memory under container limits.

## Minimal Working Setup

The repository ships a hardened unit file at `packaging/dinkydb.service`:

```ini
[Service]
Type=simple
User=dinkydb
Group=dinkydb
RuntimeDirectory=dinkydb
RuntimeDirectoryMode=0750
StateDirectory=dinkydb
StateDirectoryMode=0750
Environment="MALLOC_ARENA_MAX=4" "MALLOC_TRIM_THRESHOLD_=131072"
ExecStart=/usr/bin/dinky serve --data-dir /var/lib/dinkydb --socket /run/dinkydb/dinkydb.sock --rpc-tcp 127.0.0.1:3466 --no-legacy-wire --auto-tune server
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
MemoryHigh=512M
MemoryMax=768M
OOMScoreAdjust=200
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=strict
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=any
IPAddressAllow=localhost
```

Install the unit, wait for readiness, and check health:

```sh
sudo cp packaging/dinkydb.service /etc/systemd/system/dinkydb.service
sudo systemctl daemon-reload
sudo systemctl enable --now dinkydb
dinky ready -S /run/dinkydb/dinkydb.sock --timeout 10 --ai
dinkyadmin -S /run/dinkydb/dinkydb.sock status --ai
```

## How It Works

`dinky serve` opens `.dinky` files inside `--data-dir` on demand and shares a single `BufferPool` `FrameBudget` across all open databases. This avoids duplicating page caches when hosting dozens of small databases.

Two protocol modes exist:

| Listener | Default Port / Socket | Protocol |
| :--- | :--- | :--- |
| RPC TCP (`--rpc-tcp`) | `127.0.0.1:3466` | `DNKY` v2 framed binary with 128-bit BLAKE3 tags |
| RPC Unix (`--rpc-socket`) | `/run/dinkydb/dinkydb-rpc.sock` | `DNKY` v2 framed binary |
| Legacy SQL TCP (`--tcp`) | `127.0.0.1:3465` | Legacy SQL wire (disabled with `--no-legacy-wire`) |
| Legacy SQL Unix (`--socket`) | Set via `--socket` | Legacy SQL wire or `DNKY` v2 when `--no-legacy-wire` is set |

For new deployments, pass `--no-legacy-wire` and keep clients on `DNKY` v2. If you expose TCP beyond loopback, bind to a private interface or tunnel and require `--password-file` rather than `--password`.

After binding sockets, `dinky serve` applies Landlock filesystem confinement and seccomp W^X rules where the kernel supports them.

On Linux, `dinky serve` checks `MALLOC_ARENA_MAX` at startup. If unset (and `DINKY_NO_ARENA_TUNE` is unset), it re-execs in place with `MALLOC_ARENA_MAX` clamped to `2..=8` and `MALLOC_TRIM_THRESHOLD_=131072` so worker threads do not fragment glibc arenas into tens of MiB of unreturned RSS. Combined with `--auto-tune server` and `dynamic_stabilizer = true`, the daemon trims cache pressure against `MemoryHigh` and `MemoryMax`.

Day-to-day operations (via `dinky` or its [[Companion Wrappers|Companion-Wrappers]]):

```sh
dinkytop -h 127.0.0.1 -P 3466
dinkyadmin -h 127.0.0.1 -P 3466 databases --ai
dinkyadmin -h 127.0.0.1 -P 3466 create-db analytics --if-not-exists --ai
dinkyadmin -h 127.0.0.1 -P 3466 clone-db app app_staging --ai
dinkyadmin -h 127.0.0.1 -P 3466 queries --ai
dinkyadmin -h 127.0.0.1 -P 3466 kill 14 --ai
dinkyadmin -h 127.0.0.1 -P 3466 -D app checkpoint --ai
dinkybackup -h 127.0.0.1 -P 3466 -D app /backups/app-live.dinky --ai
dinkydump -h 127.0.0.1 -P 3466 --all-databases --compress zst -o /backups/sql/ --ai
```

Use `dinky ready -h 127.0.0.1 -P 3466 --timeout 15 --quiet` in systemd `ExecStartPost`, container healthchecks, or CI pipelines to block until `dinky serve` accepts `DNKY` v2 connections.

## Common Pitfalls

`packaging/dinkydb.service` sets `IPAddressDeny=any` and `IPAddressAllow=localhost`. Remote TCP clients will be blocked unless you add a systemd drop-in override allowing your subnet or keep access over a local proxy.

Passing both `--password` and `--password-file` fails immediately at startup. Prefer `--password-file` with mode `0600` owned by `dinkydb` so secrets never appear in `ps` output.

`ATTACH` is disabled in server mode to prevent cross-database path traversal.

## See Also

- [[Configuration and Auto-Tune|Configuration-and-AutoTune]]
- [[Companion Wrappers|Companion-Wrappers]]
- [[Dump, Restore, and Export|Dump-Restore-and-Export]]
- [[dinky CLI|dinky-CLI]]
- [[Troubleshooting and Diagnostics|Troubleshooting-and-Diagnostics]]
- [Server and Wire Protocol Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/server-wire.md)
- [Wire Client Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/wire-client.md)
