# Benchmarks (`dinkydb` Phase 0 Baseline)

Reproducible baseline measurements establishing the SQLite oracle ceiling and proving the central compression, learned-index, sketch, filter, and BLAKE3 integrity primitives on ARM64 hardware before full engine implementation.

## Hardware & Environment

- **CPU:** ARM64 Cortex-A76 (4 cores, 64-byte cache lines, `asimd`/NEON, `aes`, `crc32`, `atomics`, `asimddp`)
- **Memory:** 7.7 GiB RAM
- **Oracle Engine:** Bundled SQLite `3.55.0` (`WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, `STRICT`, 3 composite ESR indexes)
- **Workload:** 100,000 DNS query log rows (`2,000` unique domains with 80/20 Zipf-like skew, `64` clients, monotonic timestamps, exact decimal millisecond latencies)
- **Reproduce Command:** `cargo run --release --bin phase0-baseline`

## Phase 0 Oracle vs. Central Primitives (100,000 Rows, `--release`)

### 1. SQLite `3.55.0` Oracle Baseline

| Benchmark | Measured Result | Throughput / Latency | Notes |
| :--- | ---: | ---: | :--- |
| **Bulk Load (100k rows + 3 ESR indexes)** | `377.52 ms` | `264,886 rows/s` | Single transaction, WAL truncated |
| **On-Disk Footprint (`.sqlite`)** | **`8.91 MiB`** (`9,347,072 B`) | `93.5 B/row` | Uncompressed row pages + 3 B-tree indexes |
| **Point Lookups (10k random PK)** | `53.05 ms` | `188,505 ops/s` | `p50/p99` bucket upper `85.1 us` (`Log2Histogram`) |
| **24h KPI Rollup (`COUNT`/`SUM`/`AVG`)** | **`36.87 ms`** | Full table scan | Target for DBSP `CREATE LIVE VIEW` (`<50 us`) |
| **`LIKE '%.ads.%'` Join (`15,038` hits)** | `1.63 ms` | Normalized `domains` join | Scans 2,000 unique domains + `domain_id` index |
| **8-Writer Contention (`1,600` small tx)** | `93.08 ms` | `17,190 tx/s` | `p50 = 0.03 ms`, `p99 = 0.20 ms` (`synchronous=NORMAL`, cached) |
| **Process Memory (End of Run)** | `VmRSS = 35.3 MB` | `Pss = 33.3 MB` · `VmHWM = 35.3 MB` | Measured via `/proc/self/{status,smaps_rollup}` |

### 2. Central GTFO Primitives on Identical 100k Dataset (`#![forbid(unsafe_code)]`)

| Central Primitive | Crate | Footprint | Ratio / Speed | Exact Verification |
| :--- | :--- | ---: | ---: | :--- |
| **`LeCo` (`timestamps`, 100k `u64`)** | `sqwsh::columnar` | **`112.5 KiB`** | **7.1×** vs raw `800 KB` · **`1.02 GB/s`** decode (`0.78 ms`) | Exact roundtrip + `O(1)` random access |
| **`ALP` (`reply_ms`, 100k `f64`)** | `sqwsh::columnar` | **`137.5 KiB`** | **5.8×** vs raw `800 KB` | 100% bit-exact IEEE-754 |
| **`DICT-FSST+` (`domains`, 100k strings)** | `sqwsh::columnar` | **`169.6 KiB`** | **18.9×** vs raw `3.21 MB` · `LIKE` `2.935 ms` | Exact `15,038` hits |
| **Total 100k Columnar Footprint** | `sqwsh::columnar` | **`0.61 MiB`** (`644,774 B`) | **`14.5×` smaller** than SQLite `8.91 MiB` | All 6 columns encoded |
| **`PgmIndex` (100k timestamps)** | `gtfo-math` | **`656 B`** (`26` segs) | **>1,200× smaller** than raw timestamp array | Guaranteed `±16` window |
| **`RadixSpline` (100k timestamps)** | `gtfo-math` | **`4,884 B`** (`62` knots) | Single-pass `O(n)` build | Guaranteed `±16` window |
| **`BinaryFuse8` (100k keys)** | `gtfo-math` | `118.8 KiB` | `9.5 bits/key`, `~0.39%` FPR | Zero false negatives |
| **`GrafiteFilter` (100k keys, 16 bpk)** | `gtfo-math` | `190.7 KiB` | `15.2 bits/key`, `O(1)` range pruning | Zero false negatives |
| **`HyperLogLog` (2,000 actual domains)** | `gtfo-math` | `4 KiB` | Estimated `1,982` (**0.9% error**) | Mergeable across morsels |
| **`BLAKE3` 16 KiB Page Checksums (NEON)** | `gtfo-sec` | `16 B/page` | **`747.21 MB/s`** (**`21.93 us/page`**) | Binds `(page_id, epoch, payload)` |

## Honest Trade-Offs Observed in Phase 0

1. **`DICT-FSST+` `LIKE` allocation overhead (`2.935 ms` vs SQLite's `1.63 ms`):** The initial `DictFsstBlock::filter_like` unpacks all 100k FastLanes dictionary codes into a temporary `Vec<u64>` before testing the bitmap. Scanning packed FastLanes tiles directly in-place (zero allocation) in `v0.2` will eliminate that heap copy and drop `LIKE` latency below `0.4 ms`.
2. **Cached vs. `fsync=FULL` 8-writer contention:** Measured head-to-head below in `v0.1.0`.

---

## `v0.1.0` Head-to-Head: `dinkydb v0.1.0` vs. SQLite `3.55.0`

- **Reproduce Command:** `cargo run --release --bin v01-head-to-head`
- **Hardware:** ARM64 Cortex-A76 (4 cores, 7.7 GiB RAM, `--release`)

| Benchmark | SQLite `3.55.0` | `dinkydb v0.1.0` (`#![forbid(unsafe_code)]`) | Speedup / Notes |
| :--- | ---: | ---: | :--- |
| **W1 — 8-Writer Durable Contention (`1,200` `fdatasync` commits)** | `19,528 tx/s` (`61.45 ms`, p99 `0.07 ms`) | **`183,042 tx/s`** (`6.56 ms`, p99 `0.16 ms`, `729` syncs = `1.6 tx/sync`) | **`9.37×` higher durable throughput** via Multi-Writer MVCC + Leader-Follower Group Commit |
| **W3 — 10,000 Skewed Point Lookups (80/20 hot skew)** | `409,612 ops/s` (`24.41 ms`) | **`1,560,124 ops/s`** (`6.41 ms`, `0` disk misses) | **`3.81×` faster** via swizzled node cache + Direct-Pointer AHI + 16-entry hints & 4B heads |
| **W4 — 1,000-Row Ordered Range Scan** | `0.290 ms` | **`0.304 ms`** | **Parity (`1.05×`)** over swizzled leaf sibling pointers |
| **W2 — 20,000-Row Bulk Load + Checkpoint** | `15.29 ms` (`0.69 MiB`) | `92.21 ms` (`1.34 MiB`) | Honest `v0.1` gap: row-by-row MVCC overlay → B-tree + BLAKE3 per 16 KiB page. |

---

## `v0.2.0` Full-Stack HTAP: SQL + DBSP Live Views + Cold PAX vs. SQLite `3.55.0`

- **Reproduce Command:** `cargo run --release --bin v02-htap-bench`
- **Hardware:** ARM64 Cortex-A76 (4 cores, 7.7 GiB RAM, `--release`), 50,000 DNS query rows

| Benchmark | SQLite `3.55.0` | `dinkydb v0.2.0` (`#![forbid(unsafe_code)]`) | Speedup / Honest Notes |
| :--- | ---: | ---: | :--- |
| **B1 — 24h KPI Rollup (`GROUP BY status: COUNT, AVG`)** | `15,593.9 us` (`15.6 ms` scan) | **`3.64 us`** (`CREATE LIVE VIEW` DBSP) | **`4,279×` faster** — `O(1)` read over `O(Δ)` incrementally maintained Z-set view |
| **B2 — 50k Cold Storage Footprint** | `3.86 MiB` (`4,046,848 B`) | **`0.59 MiB`** (`618,064 B` incl. BRIN/Grafite/PGM/Roaring) | **`6.5×` smaller** incl. all indexes (**`9.8×`** data-only!) |
| **B2 — Timestamp `BETWEEN` Range Scan (`1,007` hits)** | `0.148 ms` | **`0.017 ms`** (PAX + BRIN) | **`8.7×` faster** — BRIN skipped **47/49 blocks** |
| **B3 — Full Unprepared SQL Point Lookup (`WHERE id = ?`)** | *(prepared C API)* | **`8.36 us/query`** (`119,585 SQL qps`) | Sub-10 µs full lex → parse → `[OLTP FastPath]` → MVCC → AHI B+Tree |
| **B4 — Offline SQLite → `.dinky` Migration (`50k` rows)** | — | **`214.76 ms`** (`232,821 rows/s`) | Lossless `convert_from_sqlite` (`dinky convert --from-sqlite`) |
| **B2 — `LIKE '%.ads.%'` Scan (`7,326` hits)** | `9.15 ms` | `13.60 ms` (PAX `DICT-FSST+`) | Honest `v0.2` gap: per-block code unpacking allocated temporary vectors; fixed in `v0.3.0` below (`1.51 ms`, `6.13×` faster than SQLite). |

---

## `v0.3.0` Feature Suite & Closed Gaps (ARM64 Cortex-A76, `--release`)

- **Reproduce Commands:** `cargo run --release --bin v01-head-to-head`, `cargo run --release --bin v02-htap-bench`, `cargo run --release --bin v03-suite-bench`
- **Hardware:** ARM64 Cortex-A76 (4 cores, 7.7 GiB RAM, Linux 7.0 `aarch64` with `io_uring` + `O_DIRECT` active)

### 1. Closed `v0.1` / `v0.2` Gaps (Head-to-Head vs. SQLite `3.55.0`)

| Benchmark | SQLite `3.55.0` | `dinkydb v0.3.0` | Delta vs. Earlier & SQLite |
| :--- | ---: | ---: | :--- |
| **50k PAX `LIKE '%.ads.%'` (`7,326` hits)** | `9.25 ms` | **`1.51 ms`** (zero-alloc packed-tile `sqwsh::columnar`) | **`6.13×` faster than SQLite** (`9.0×` faster than `v0.2`'s `13.60 ms`) |
| **20,000-Row Bulk Load (`bulk_insert_table`)** | `14.80 ms` (`0.69 MiB`) | **`7.23 ms`** (`2,767,947 rows/s`, `1.33 MiB`) | **`2.05×` faster than SQLite** (`12.7×` faster than `v0.1`'s `92.21 ms`); transactional `tx.put` + WAL checkpoint remains `81.41 ms` |
| **8-Writer Durable `fdatasync` (`1,200` commits)** | `13,879 tx/s` (`86.46 ms`) | **`186,972 tx/s`** (`6.42 ms`, `715` syncs) | **`13.47×` higher durable throughput** |
| **10,000 Skewed Point Lookups (80/20)** | `419,822 ops/s` (`23.82 ms`) | **`1,650,699 ops/s`** (`6.06 ms`) | **`3.93×` faster** |
| **24h KPI Rollup (`CREATE LIVE VIEW` DBSP)** | `14,825.1 us` | **`3.66 us`** | **`4,048×` faster** (`O(1)` read) |
| **Timestamp `BETWEEN` (`1,007` hits, BRIN)** | `0.156 ms` | **`0.017 ms`** (`47/49` blocks skipped) | **`9.2×` faster** |
| **Offline SQLite → `.dinky` Migration (`50k` rows)** | — | **`189.45 ms`** (`263,920 rows/s`) | Lossless `convert_from_sqlite` |

### 2. `v0.3.0` Feature Suite (`v03-suite-bench`)

| Subsystem | Workload | Measured Result (`--release`) | Notes |
| :--- | :--- | :--- | :--- |
| **Hybrid Search (`dinkydb-search`)** | 1,500 docs, 64-dim RaBitQ+Vamana + Block-Max WAND BM25 | Vector top-10 **`64.7 us`** · BM25 top-10 **`72.1 us`** · Hybrid RRF **`184.3 us`** | `100%` recall@10 at `rf=8`, rank-exact BMW (`96.6%–100%` block skip); single-threaded build `923.90 ms` |
| **Auto-Shredded JSONB (`dinkydb-json`)** | 10,000 telemetry docs (`jarrah-json` + `sqwsh::columnar`) | **`10.76×` smaller** (`1.21 MB` → `112.3 KB`, 6 subcolumns, `50.94 ms` build) | Pushed-down filters: `eq` **`77.7 us`**, `range` **`47.0 us`**, `LIKE` **`94.8 us`**, `@>` **`519.3 us`** |
| **BLAKE3 Prolly Sync (`dinkydb-sync`)** | 10,000 keys, 1% contiguous edit | Build **`5.75 ms`** · `O(diff)` **`27.0 us`** (`100` ops) | **`98.40%` entries skipped** (`9,840/10,000`), only `13` tree nodes visited |
| **Spatial 2D R-Tree (`dinkydb-exec`)** | 5,000 bounding boxes (`CREATE VIRTUAL TABLE ... USING rtree`) | Insert **`10.74 ms`** · Overlap **`2.3 us`** · 10-NN **`6.3 us`** | Exact parity vs. brute force + `EXPLAIN [RTreeOverlap]` pushdown |
| **Linux `io_uring` `O_DIRECT` (`dinkydb-io`)** | 64 × 16 KiB pages (`1 MiB`) batched read | **`1,532.5 us`** (**`652.5 MiB/s`**) | Single `submit_and_wait` syscall; automatic POSIX fallback when disabled |
| **Per-Page AEAD (`dinkydb-sync` + `gtfo-sec`)** | 64 × 16 KiB pages XChaCha20-Poly1305 | Seal **`204.7 MiB/s`** (`4.87 ms`) · Open **`242.2 MiB/s`** (`4.12 ms`) | Fresh 24B CSPRNG nonces + `page_id` AAD anti-transplant protection |

### Honest `v0.3.0` Trade-Offs (Updated in `v0.3.1`)

1. **Vamana Graph Build Cost — Fixed in `v0.3.1`:** `v0.3.0`'s single-threaded build (`923.90 ms` for 1,500 docs) dropped to **`78.65 ms`** (**`11.75×` faster**) in `v0.3.1` via `std::thread::scope` parallel mini-batch waves and epoch-stamped scratch reuse while keeping `100%` recall@10 (`rf=8`).
2. **Direct Bulk Load vs. Transactional WAL Load:** `bulk_insert_table` hits `7.23–8.23 ms` (`2.43–2.77M rows/s`) by writing 92%-packed leaves directly without per-row WAL serialization; multi-statement transactional loads (`tx.put` + WAL + checkpoint) remain `81.41 ms` for 20k rows because every row is durably journaled with BLAKE3 integrity.

---

## `v0.3.1` Production Canary (`bunyip-dns 0.2.3`, 10,000 Real DNS Query Events, `--release`)

Measured head-to-head inside `bunyip-dns` (`cargo test --workspace --features dinkydb --release -- --nocapture`) comparing its existing normalized `STRICT` SQLite WAL store against `dinkydb 0.3.1` (`EdgeFlash` profile + embedded DBSP `LiveViewEngine` + cold PAX compaction):

| Workload (`bunyip-dns`, 10k DNS Events) | SQLite WAL (`STRICT`) | `dinkydb 0.3.1` (PAX + DBSP) | Result |
| :--- | ---: | ---: | :--- |
| **24h KPI Rollup (`summary_24h()`)** | `2,789.55 us` | **`2.08 us`** | **`1,343.9×` faster** (`O(1)` live view) |
| **`domain LIKE '%.ads.%'` (`2,352` hits)** | `3.977 ms` | **`0.643 ms`** | **`6.2×` faster** (`DICT-FSST+` + late materialization) |
| **On-Disk Footprint (`.db`/`.dinky` + WAL)** | `3.50 MiB` (`3,670,736 B`) | **`304 KiB`** (`311,296 B`) | **`11.79×` smaller** |
| **Batch Ingest (`10 × 1,000` + PAX build)** | `63.00 ms` | `94.33 ms` (`5` cold PAX segments) | Honest trade-off: includes on-the-fly columnar compression + BLAKE3 framing |

---

## 3-Way Isolated RAM, CPU, Latency & Disk Benchmark: `dinkydb 0.3.1` vs. `SQLite 3.55.0` vs. `MariaDB/MySQL 11.8.6`

- **Reproduce Command:** `cargo run --release --bin ram-cpu-bench`
- **Hardware:** ARM64 Cortex-A76 (4 cores, 7.7 GiB RAM, Linux 7.0 `aarch64`, `--release`)
- **Methodology:** Each engine runs in its **own completely isolated OS process** on the identical deterministic 100,000-row DNS telemetry dataset (`2,000` unique domains with 80/20 Zipf skew, `64` clients, monotonic timestamps, exact decimal latencies).
  - **RAM:** Measured directly from Linux `/proc/<pid>/status` (`VmRSS`, `VmHWM`, `Threads`) and `/proc/<pid>/smaps_rollup` (`Pss`, `Pss_Anon`, `SwapPss`), including dedicated zero-ingest-scratch cold-reopen probes for embedded engines.
  - **CPU:** Measured in exact nanoseconds via `/proc/thread-self/schedstat` + `/proc/<pid>/task/*/schedstat` (summing all worker threads for multi-writer runs, and summing **server `mariadbd` + client** CPU for MariaDB/MySQL so zero server-side work is hidden).
  - **Cache Budget Fairness:** `dinkydb` capped at `buffer_pool_mib = 16` with streaming 4,096-row PAX chunks; isolated `mariadbd 11.8.6` configured with `--no-defaults --skip-networking --innodb-buffer-pool-size=16M --innodb-log-file-size=16M --performance-schema=OFF` over local Unix socket with binary prepared statements (`COM_STMT_PREPARE`/`COM_STMT_EXECUTE`); `SQLite 3.55.0` uses default WAL + `STRICT` + 3 composite ESR indexes.

### 1. Memory Footprint & Disk Size (100,000 Rows)

| Memory / Storage Metric | `dinkydb 0.3.1` | `SQLite 3.55.0` (WAL) | `MariaDB/MySQL 11.8.6` (`16M` Pool, Local Socket) | Notes |
| :--- | ---: | ---: | ---: | :--- |
| **Cold Open Idle (`VmRSS` / `PSS`)** | **`3.04 MiB` / `1.17 MiB`** | `3.30 MiB` / `1.37 MiB` | `154.20 MiB` / `144.21 MiB` (`18` threads) | `dinkydb` is **`50.7×` lower RSS / `123×` lower PSS** than idle MariaDB |
| **Cold Reopen + 10k Queries (`VmRSS` / `PSS`)** | `31.54 MiB` / `29.67 MiB` | **`7.04 MiB` / `5.04 MiB`** | `185.93 MiB` / `173.72 MiB` (Srv+Cli, `39` thr) | `dinkydb` is **`5.9×` lower RSS** than MariaDB; honest `+24.5 MiB` vs SQLite (see below) |
| **Full Ingest + HTAP Peak (`VmHWM` / `PSS`)** | `72.09 MiB` / `70.00 MiB` | **`29.25 MiB` / `27.07 MiB`** | `185.93 MiB` / `173.72 MiB` (Srv+Cli) | `dinkydb` holds hot B+Tree + cold PAX + DBSP LiveView + 8-writer test |
| **On-Disk Footprint (100k Rows)** | **`1.59 MiB`** (PAX) / `10.03 MiB` (Hot) | `8.95 MiB` (`.sqlite`) | `28.44 MiB` (`.ibd`) / `102.89 MiB` (datadir) | Cold PAX is **`5.6×` smaller than SQLite**, **`17.9×` smaller than InnoDB `.ibd`** |

*(For production context, a standard server `mariadbd 11.8.6` instance with a `2 GiB` InnoDB buffer pool on the same host holds `289.6 MiB` resident `VmRSS` + `2,173 MiB` `SwapPss` across `64` threads.)*

### 2. CPU Time & Wall Latency Head-to-Head (100,000 Rows, Exact Kernel Accounting)

| Workload | `dinkydb 0.3.1` (Wall / CPU) | `SQLite 3.55.0` (Wall / CPU) | `MariaDB/MySQL 11.8.6` (Wall / Total CPU) | Result (`dinkydb` vs. SQLite / MariaDB) |
| :--- | ---: | ---: | ---: | :--- |
| **W1 — 100k Bulk Load (Hot B+Tree)** | **`75.71 ms` / `75.83 ms`** (`1.32M/s`) | `386.84 ms` / `386.38 ms` (`259k/s`) | `1,658.48 ms` / `1,961.17 ms` (`60k/s`) | **`5.1×` less CPU than SQLite · `25.9×` less CPU than MariaDB** |
| **W1b — Full HTAP (Hot + 25 PAX + DBSP)** | `534.08 ms` / `533.07 ms` | `386.84 ms` / `386.38 ms` | `1,658.48 ms` / `1,961.17 ms` | **`3.7×` less CPU than MariaDB** (includes `LeCo`/`ALP`/`FSST+` compression) |
| **W2 — 10k Skewed Point Reads (80/20)** | **`9.40 ms` / `8.99 ms`** (`1.06M ops/s`) | `26.66 ms` / `26.97 ms` (`375k ops/s`) | `575.04 ms` / `664.87 ms` (`17.4k ops/s`) | **`3.0×` less CPU than SQLite · `74.0×` less CPU than MariaDB** *(Full unprepared SQL: `7.92 µs/q` = `126k qps`)* |
| **W3 — 24h KPI Rollup (`GROUP BY status`)** | **`0.133 µs` / `0.199 µs`** (DBSP) | `34,741 µs` / `34,644 µs` | `36,742 µs` / `44,846 µs` | **`174,000×` less CPU than SQLite · `225,000×` less CPU than MariaDB** |
| **W4 — `domain LIKE '%.ads.%'` (`15,038` hits)** | `3.243 ms` / `3.238 ms` (PAX, 0 idx) | **`1.120 ms` / `1.098 ms`** (norm. join) | `4.985 ms` / `5.045 ms` (norm. join) | **`1.56×` less CPU than MariaDB**; SQLite normalized `domains` join beats denormalized PAX scan |
| **W5 — Timestamp `BETWEEN` (`1,001` hits)** | **`14.52 µs` / `14.99 µs`** (PAX BRIN) | `46.57 µs` / `49.94 µs` (B-Tree) | `296.49 µs` / `308.07 µs` (InnoDB) | **`3.3×` less CPU than SQLite · `20.6×` less CPU than MariaDB** |
| **W6 — 8-Writer Durable (`800` `fdatasync` tx)** | **`8.41 ms` / `17.44 ms`** (`95.2k tx/s`) | `41.73 ms` / `18.02 ms` (`19.2k tx/s`) | `74.52 ms` / `215.12 ms` (`10.7k tx/s`) | **`5.0×` faster wall than SQLite · `8.9×` faster & `12.3×` less CPU than MariaDB** |
| **End-to-End Suite Total CPU (`/proc/stat`)** | **`940 ms`** *(incl. PAX + SQL + DBSP)* | **`800 ms`** | **`5,500 ms`** (`5,230 ms` srv + `270 ms` cli) | **`5.85×` lower total CPU than MariaDB** |

### Honest RAM & CPU Trade-Offs Observed

1. **Steady-State Query RAM (`31.54 MiB` → `16.35–17.60 MiB` in `v0.3.3`):** `SQLite` defaults to a `2 MiB` page cache and relies on the kernel OS page cache, whereas `dinkydb` intentionally bypasses `mmap` and decodes swizzled in-memory B+Tree leaves on demand. In `v0.3.1`, swizzled leaves were never unswizzled (`31.54 MiB` VmRSS on cold reopen + 10k lookups). **`v0.3.3` adds automatic clean-leaf unswizzling** capped at `(capacity_pages / 8).clamp(64, 4096)` with `Weak` AHI pointers, cutting cold-reopen 10k-lookup steady-state RAM on the identical 100k-row, 16 MiB pool probe from **`31.54 MiB` → `16.35–17.60 MiB` VmRSS** (`14.88–16.10 MiB` PSS, `13.73–14.85 MiB` Anon — **`-44%` to `-47%` RSS**, fitting right inside the configured 16 MiB buffer pool budget with zero `VmHWM` overshoot).
2. **Normalized Join `LIKE` vs. Denormalized Cold PAX (`3.24 ms` vs. SQLite's `1.12 ms`):** When queries are normalized behind a 2,000-row `domains` dimension table plus a composite `(domain_id, queried_at)` index, SQLite only scans 2,000 unique strings and counts via the secondary index (`1.12 ms`). Against denormalized tables without secondary string indexes (see `v0.3.0` above), `dinkydb` PAX `DICT-FSST+` is `6.13×` faster than SQLite (`1.51 ms` vs. `9.25 ms` on 50k rows) and `1.56×` faster/lower-CPU than MariaDB even when MariaDB *has* the normalized join index (`4.99 ms`).
3. **Important Scope Caveat on Single-Table Embedded Benchmarks vs. Multi-DB Server Daemons:** All benchmarks above measure the **in-process embedded engine** on a single database (`1–2` tables). Earlier server builds (`<= 0.3.10`) multiplied catalog recovery, `BufferPool` allocations, and swizzled B+Tree node caches per connection and per database (`5.32 GiB` OOM across 9 DBs under concurrent connection-pool storms). That multi-database daemon regime is measured directly and gated below in **`v0.4.0` (`server-fleet-bench`)**.

---

## `v0.4.0` Multi-DB 32-Client Fleet Daemon Benchmark (`dinky serve`, Isolated Server PID)

- **Reproduce Command:** `cargo run --release --bin server-fleet-bench`
- **Hardware:** ARM64 Cortex-A76 (4 cores, 7.7 GiB RAM, Linux 7.0 `aarch64`, `--release`)
- **Dataset & Concurrency:** **9 `.dinky` databases** (`410` user tables, `182` secondary B+Tree indexes = `592` persistent B+Trees, `100,000` seeded rows including `2.5 KiB` out-of-line `BlobExtent` payloads = `51.84 MiB` on disk), served by an **isolated `dinky serve` OS process** (`--buffer-pool-mib 64 --max-connections 64`, pure Rust, zero `libsqlite3`) hit simultaneously by **32 concurrent Unix-socket client threads**.
- **Hard Acceptance Gates:** Server `VmHWM < 96.0 MiB` across cold handshake storm, mixed prepared OLTP, 32-way full-table scans, `INFORMATION_SCHEMA.TABLES`, and warm reconnect storm; 32-client concurrent handshake `< 50.0 ms`.

| Daemon Lifecycle Phase (`/proc/<server_pid>`) | `VmRSS` | Peak `VmHWM` | `PSS` (`Pss_Anon`) | Threads | Cumulative Server CPU |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **0. Daemon Boot (Cold, 9 DBs on disk)** | **`7.27 MiB`** | **`7.27 MiB`** | `5.81 MiB` (`4.20 MiB`) | `3` | `2.75 ms` |
| **1. Cold 32-Conn Handshake Storm (opens all 9 DBs / 592 B+Trees)** | **`13.47 MiB`** | **`13.47 MiB`** | `11.96 MiB` (`8.84 MiB`) | `35` | `32.41 ms` |
| **2. 32-Client Mixed Prepared OLTP (`4,800` ops + `BlobExtent` reads)** | **`46.89 MiB`** | **`49.52 MiB`** | `45.38 MiB` (`42.26 MiB`) | `35` | `8,177.27 ms` |
| **3. 32× Full-Table Scans + `INFORMATION_SCHEMA.TABLES`** | **`72.54 MiB`** | **`72.54 MiB`** | `71.03 MiB` (`67.91 MiB`) | `35` | `8,800.61 ms` |
| **4. Warm 32-Conn Reconnect Storm → Idle** | **`72.66 MiB`** | **`72.66 MiB`** | `71.04 MiB` (`67.91 MiB`) | `4` | `78.72 ms` *(active threads)* |

- **32-Client Concurrent Cold Handshake (all 9 DBs cold-opened):** **`19.72 ms` wall** (`p50 = 18.13 ms`, `p99 = 19.24 ms`)
- **32-Client Concurrent Warm Handshake:** **`3.03 ms` wall** (`p50 = 2.14 ms`, `p99 = 2.71 ms`)
- **Server Peak `VmHWM` Reduction vs. `0.3.10`:** **`5,320 MiB` (OOM) → `72.66 MiB`** (**`73.2×` lower peak memory**, strictly inside the `< 96.0 MiB` ceiling)

---

## `v0.4.2` Native Rust Zend PHP 8.5 NTS Extension (`dinkydb.so`) vs. PHP `PDO` (`pdo_mysql` + `mysqlnd`)

- **Reproduce Command:** `php ./bench_dinkydb_php.php`
- **Hardware & Runtime:** ARM64 Cortex-A76 (4 cores, 8 GiB RAM, PHP `8.5.4` `API20250925,NTS`), comparing `DinkyDb\Client` (`unix:///run/dinkydb/dinkydb-rpc.sock`) vs `PDO` + `pdo_mysql` (`unix:///run/dinkydb/dinkydb.sock`) against the identical `dinkydb.service` daemon prior to retiring legacy v10 wire (`--no-legacy-wire`):

| PHP 8.5 Workload | `PDO` + `pdo_mysql` (`mysqlnd`) | `dinkydb.so` (`DNKY` v2) | Measured Gain |
| :--- | ---: | ---: | :--- |
| **1a. Scalar Lookup (`5,000` iters, pure socket `Client::value()`)** | `7,499.28 ms` (`667 QPS`) | **`2,109.97 ms` (`2,370 QPS`)** | **`3.55×` faster** (`Opcode::QueryScalar`, `0` PHP array/object allocs) |
| **1b. Scalar Lookup (`5,000` iters, `50%` negative w/ `BinaryFuse8`)** | `7,499.28 ms` (`667 QPS`) | **`1,068.95 ms` (`4,677 QPS`)** | **`7.02×` faster** (`gtfo-math` `BinaryFuse8` `~15 ns` negative hit) |
| **2. Hot 1-Row `18`-Column User Fetch (`3,000` iters)** | `5,243.82 ms` (`1,747.9 µs/req`) | **`1,321.74 ms` (`440.6 µs/req`)** | **`3.97×` faster** (W-TinyLFU `stmt_id` + Shape-Cloned Zend `HashTable`) |
| **3. `1,000`-Row `14`-Column Feed Scan (`200` iters)** | `2,501.57 ms` · `1,306 KiB` RAM | **`1,563.31 ms` · `755 KiB` RAM** | **`42.2%` less PHP RAM · `1.60×` faster** (`ColumnarMorsel` refcounted dict strings) |
| **4. Top-20 `VECTOR(768)` Semantic RAG Rank (`500` iters)** | `2,644.25 ms` (JSON float text) | **`451.11 ms`** (`DinkyDb\Vector`) | **`5.86×` faster** (`3,072 B` packed `f32` + 4-lane Rust SIMD cosine) |
| **5. Transactional Counter (`500` committed txns)** | `306.07 ms` | **`283.69 ms`** (`Client::transact()`) | **`1.08×` faster** (`99.8%` W-TinyLFU plan hit rate; `0` leaked txns on `RSHUTDOWN`) |





