# dinkybench

Quick hardware-aware OLTP and analytical scan smoke benchmarker for `dinkydb` v0.4.3, invoked as either `dinkybench` (multicall wrapper) or `dinky bench`. It fills the role of `pgbench` (for fast local sanity checks) and `sqlite3` ad-hoc timing scripts, reporting batched insert throughput, point-lookup latency percentiles, and `GROUP BY` aggregate scan time alongside the active CPU SIMD dispatch level.

## Synopsis

```sh
dinkybench [--rows <N>] [--reads <N>] [--path <file.dinky>] [--json | --ai]
dinky bench [--rows <N>] [--reads <N>] [--path <file.dinky>] [--json | --ai]
```

## Common Examples

Run the default smoke benchmark (2,000 inserts, 500 point reads, 32-group aggregate) in a temporary directory:
```sh
dinkybench
```

Scale up row and lookup counts to measure latency on a larger working set:
```sh
dinkybench --rows 50000 --reads 5000
```

Benchmark against a specific filesystem or NVMe mount path:
```sh
dinkybench --rows 10000 --reads 2000 --path /mnt/nvme/test-bench.dinky
```

Emit structured JSON or compact `--ai` output for CI regression checks:
```sh
dinkybench --json --rows 20000 --reads 2000
dinkybench --ai --rows 20000 --reads 2000
```

## Options

| Flag | Default | Notes |
| :--- | :--- | :--- |
| `--rows <N>` | `2000` | Number of rows to insert into `bench_kv`. Values below `10` are clamped to `10`. |
| `--reads <N>` | `500` | Number of pseudo-random point lookups (`SELECT id, score, body FROM bench_kv WHERE id = ...`). Values below `10` are clamped to `10`. |
| `--path <file.dinky>` | temp dir | Custom database file path. When omitted, creates `<temp_dir>/dinky-bench-<PID>/bench.dinky` and deletes it on exit. |
| `--json` | `false` | Emit JSON summary with `version`, `simd`, insert/read throughput, `p50`/`p95`/`p99` microsecond percentiles, and `agg_ms`. Mutually exclusive with `--ai`. |
| `--ai` | `false` | Emit compact `@dinky cmd=bench` header and `#bench[3/3]` TSV table. Mutually exclusive with `--json`. |
| `--top <N>` | accepted | Parsed and validated for CLI consistency with other `--ai` commands; benchmark output always has 3 rows. |
| `-h, --help` | `false` | Print usage text and exit `0`. |

## Behavior and Edge Cases

- Workload stages: opens the database with `NamedProfile::HtapFast`, creates `bench_kv (id INT PRIMARY KEY, grp INT, score DOUBLE, body TEXT)`, then runs:
  1. Batched inserts of 100 rows per `INSERT` statement inside a single `BEGIN`/`COMMIT` transaction.
  2. Point lookups using a multiplicative hash sequence (`(i * 2654435761) % rows`), recording per-query latency in microseconds inside a `Log2Histogram` for `p50`, `p95`, and `p99`.
  3. An analytical scan (`SELECT grp, COUNT(*), SUM(score) FROM bench_kv GROUP BY grp ORDER BY grp;`) over 32 groups.
- Temp directory vs `--path` cleanup: when `--path` is omitted, the temporary directory is removed before printing results. When `--path` is provided, the file is left on disk after completion, so re-running against the same `--path` without removing it fails on `CREATE TABLE bench_kv` (table already exists).
- Latency resolution: point-lookup samples are clamped to a minimum of `1` microsecond (`as_micros().max(1)`) and bucketed in a power-of-two histogram, so `percentile_upper` reports the upper bound of the matching bucket.
- Single-threaded embedded run: `dinkybench` opens the file directly with `Database::open` and measures one writer/reader thread rather than multi-client TCP concurrency.
- Exit codes: returns `0` on success (including `--help`), `1` on invalid arguments or database errors.
- Comparing databases and inspecting query plans: use `dinkydiff` (`dinky diff`) to compare two `.dinky` snapshots across tables, and `dinky explain` to inspect execution plans for slow queries.

## Differences from `pgbench` and `sysbench`

- Zero setup required: creates its own schema, populates rows, runs reads and aggregation, and cleans up the temp directory in one invocation.
- No multi-client or custom SQL script mode: unlike `pgbench -c <clients> -f script.sql`, `dinkybench` is a single-process embedded smoke test.
- Reports runtime SIMD dispatch: every output format includes the detected CPU SIMD level (from `cpu_caps()`), which makes cross-host hardware comparisons straightforward.
- Built-in aggregate stage: measures a `GROUP BY` scan alongside OLTP point lookups to exercise both B+Tree and analytical paths.

## See Also

- [[Companion Wrappers|Companion-Wrappers]]
- [[dinky CLI|dinky-CLI]]
- [[Sync, Branching, and HTAP Tools|Sync-Branching-and-HTAP-Tools]]
- [[dinkycheck]]
