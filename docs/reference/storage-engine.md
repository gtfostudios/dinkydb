# storage-engine

`dinkydb` implements an explicit user-space storage engine (`#![forbid(unsafe_code)]` in core/MVCC/WAL, isolated `#[allow(unsafe_code)]` only in Linux `io_uring`) using `.dinky` BLAKE3-framed pages, 64-byte-aligned ARM64-safe OLC locks, a Heads/Hints B+Tree, bottom-up bulk loading, multi-writer MVCC (SI/SSI), and group-committed WAL recovery.

- **Kind:** Storage
- **Status:** Built-in (optional feature `io-uring`)
- **AI Spec:** [docs/ai/reference/storage-engine.txt](../ai/reference/storage-engine.txt)

## Overview

All durable state lives in a single `.dinky` file starting with a `Superblock` on page 0 (`DINKYDB\0`, `FORMAT_VERSION = 1`) paired with an append-only `.wal` stream. `dinkydb-io` deliberately avoids `mmap` to eliminate `SIGBUS`, uncontrolled OS writeback, and page-cache eviction cliffs. Every page frame carries a 40-byte header with a 128-bit BLAKE3 tag authenticating `(page_id, epoch, metadata + body)` on every read.

Above `StorageIo` and `BufferPool`, `dinkydb-core` layers a swizzled `BTree` (4-byte big-endian key heads, 16-entry SIMD hints, separator suffix truncation, out-of-line `BlobExtent` chains over 1024 bytes), bottom-up sorted bulk loading (92% fill factor), and a multi-writer `StorageEngine` combining in-place latest versions with backward undo chains, SI/SSI validation, pessimistic row locks, and `GroupCommitWal`. Query execution (`dinkydb-exec`) adds spill-safe `external_merge_sort` and `grace_hash_join` plus a rule/cost-based optimizer with Robust Predicate Transfer (`BinaryFuse8`).

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `Superblock` | `DINKYDB\0`, `FORMAT_VERSION = 1`, page 0 | `dinkydb-core` | `epoch = 1`, `IsolationMode::Si` | None |
| `StorageIo` | Trait: `page_size`, `read_page_raw`, `write_page_raw`, `sync_data`, `file_len`, `truncate_pages`, batch ops | `dinkydb-io` | None | None |
| `WalIo` | Trait: `append`, `sync_data`, `read_all`, `truncate_to`, `truncate_zero`, `len_bytes` | `dinkydb-io::wal_io` | None | None |
| `PosixFileIo` | `open`, `open_read_only` (`pread`/`pwrite`, advisory `try_lock`) | `dinkydb-io` | Default portable backend | `storage.io_engine = "posix"` |
| `IoUringFileIo` | `IoUring::new(64)`, `O_DIRECT` + buffered fallback, `AlignedBuf` (`SECTOR_ALIGN = 4096`) | `dinkydb-io::uring` (`feature = "io-uring"`) | `SQPOLL` disabled | `storage.io_engine = "io_uring_direct"` |
| `open_best_io` | `(path, page_size, prefer_uring) -> Result<Arc<dyn StorageIo>, IoError>` | `dinkydb-io` | Fallback to `PosixFileIo` | `storage.io_engine = "auto"` |
| `BufferPool` | Fixed-capacity CLOCK pool, `BufferPoolStats`, `PageData` | `dinkydb-io::buffer_pool` | Min 16 frames | `memory.buffer_pool_mib` |
| `FrameBudget` | Shared raw frame + `SwizzledNodeCache` budget (`5/8` raw, `3/8` swizzled via autotune) | `dinkydb-io::buffer_pool` | `max_swizzled = (cap / 4).max(32)` | `memory.buffer_pool_mib` |
| `encode_page_frame` / `verify_page_frame` | 40B header + 128-bit BLAKE3 tag bound to `(page_id, epoch, body)` | `dinkydb-io` | `DEFAULT_PAGE_SIZE = 16384` | `storage.verify_checksums_on_read` |
| `PageKind` | `Superblock=1`, `RowBTreeLeaf=2`, `RowBTreeInner=3`, `PaxColumnar=4`, `BlobExtent=5`, `BrinSummary=6`, `FreeList=7` | `dinkydb-io` | None | None |
| `OlcVersion` | `#[repr(align(64))]` atomic word (bit 0 lock, bit 1 obsolete, step 4) | `dinkydb-io` | `0` | None |
| `BTree` | Heads/Hints B+Tree, `LeafValue`, `key_head`, `shortest_separator`, `INLINE_VALUE_THRESHOLD = 1024` | `dinkydb-core::btree` | `HINT_COUNT = 16`, `AHI_MAX_ENTRIES = 2048` | None |
| `bulk` | `BULK_FILL_PERCENT = 92`, `CHECKPOINT_BULK_THRESHOLD = 64` | `dinkydb-core::bulk` | 92% leaf/inner fill | None |
| `StorageEngine` / `Transaction` | Multi-writer MVCC, `Si`/`Ssi`, `RowLockKind`, `RowLockWait`, `TxError` | `dinkydb-core::mvcc` | `Si`, `conflict_retries = 4` | `concurrency.isolation` |
| `GroupCommitWal` | `DWAL` 41B header, `WalFrameKind`, `WalOp`, `encode_wal_frame`, `recover_wal_bytes` | `dinkydb-core::wal` | `group_commit_window_us = 1000` | `concurrency.group_commit_window_us` |
| `record` codec | `Value`, `MAX_DECIMAL_SCALE = 28`, `encode_row`, `decode_row`, `decode_row_projected`, key encoders | `dinkydb-core::record` | None | None |
| `spill` | `TempSpillFile`, `estimate_row_bytes`, `external_merge_sort`, `grace_hash_join` | `dinkydb-exec::spill` | `DEFAULT_WORK_MEM_BYTES = 16 MiB` | `memory.work_mem_mib` |
| `optimizer` | `LogicalPlan`, `PhysicalPlan`, `TableStats`, `ColumnStats`, `optimize_query`, `explain`, RPT `BinaryFuse8` | `dinkydb-exec::optimizer` | `HyperLogLog` NDV | None |

## Concise Examples

Opening the best available storage backend, writing a verified superblock, and constructing a shared `FrameBudget` buffer pool:

```rust
use dinkydb_core::{IsolationMode, Superblock};
use dinkydb_io::{open_best_io, BufferPool, FrameBudget, DEFAULT_PAGE_SIZE};
use std::path::Path;

let io = open_best_io(Path::new("app.dinky"), DEFAULT_PAGE_SIZE, true)?;
let sb = Superblock::new(DEFAULT_PAGE_SIZE as u32, IsolationMode::Si);
sb.write_to(io.as_ref())?;

let budget = FrameBudget::new(1024);
let pool = BufferPool::with_shared_budget(io, 1024, budget)?;
```

Encoding and verifying a single page frame directly:

```rust
use dinkydb_io::{encode_page_frame, verify_page_frame, PageKind, DEFAULT_PAGE_SIZE};

let mut frame = vec![0u8; DEFAULT_PAGE_SIZE];
encode_page_frame(1, 7, PageKind::RowBTreeLeaf, b"payload", &mut frame)?;
let (epoch, kind, body) = verify_page_frame(1, &frame)?;
assert_eq!((epoch, kind, body), (7, PageKind::RowBTreeLeaf, &b"payload"[..]));
```

## Item Reference

### `Superblock`

Persisted on page 0 as a 64-byte payload inside a `PageKind::Superblock` frame: `DINKY_MAGIC` (`b"DINKYDB\0"`, 8B), `format_version` (`u16` LE, must equal `FORMAT_VERSION = 1`), `isolation` (`0` = `Si`, `1` = `Ssi`), 1 reserved byte, `page_size` (`u32` LE), `epoch` (`u64` LE), `catalog_root_page` (`u64` LE), and `merkle_root` (`[u8; 32]`). `write_to` encodes, writes page 0, and calls `sync_data`. `read_from` verifies page 0 checksum and kind before decoding.

### `StorageIo`

`Send + Sync` block/page abstraction implemented by `PosixFileIo`, `IoUringFileIo`, and simulation disks. Exposes `page_size`, `read_page_raw`, `write_page_raw`, `sync_data`, `file_len`, `truncate_pages` (default no-op), `read_pages_batch`, and `write_pages_batch`.

### `WalIo`

`Send + Sync` append-only WAL byte-stream abstraction (`crates/dinkydb-io/src/wal_io.rs`) implemented by `PosixWalIo` and simulator WAL backends. `PosixWalIo::open` uses `O_APPEND` with mutex-tracked length (1 syscall per append) and `fdatasync`. `PosixWalIo::open_read_only` opens existing `.wal` files without creating or modifying them, returning an empty stream if missing.

### `PosixFileIo`

Portable positioned I/O backend using `FileExt::read_at` / `write_all_at` on Unix and `seek_read` / `seek_write` on Windows, with zero `mmap`. `PosixFileIo::open` acquires an advisory exclusive OS file lock via `file.try_lock()` and fails with `ErrorKind::WouldBlock` if another writer holds it. `PosixFileIo::open_read_only` skips locking so live inspection and snapshots keep working.

### `IoUringFileIo`

Linux-only backend compiled under `feature = "io-uring"` (`crates/dinkydb-io/src/uring.rs`), the sole module in `dinkydb-io` with `#[allow(unsafe_code)]`. Uses `IoUring::new(DEFAULT_RING_ENTRIES)` (`64`) with `SQPOLL` explicitly disabled to avoid starving 4-core ARM64 workers. Opens files with `O_DIRECT` (architecture-specific flag: `0o200_000` on ARM/ARM64, `0o040_000` on x86-64) and falls back gracefully to buffered `io_uring` if `tmpfs` or similar filesystems reject `O_DIRECT`. DMA buffers use RAII `AlignedBuf` aligned to `SECTOR_ALIGN` (`4096` bytes) and stay pinned until all submitted SQEs are reaped from the completion queue (retrying on `EINTR`).

### `open_best_io`

Attempts `IoUringFileIo::open` on Linux when `prefer_uring` is `true` and `feature = "io-uring"` is enabled, preserving `WouldBlock` lock errors (never silently bypassing single-writer locking), and falling back to `PosixFileIo::open` if `io_uring` is blocked by kernel or seccomp policy.

### `BufferPool`

Fixed-capacity user-space page cache with CLOCK cooling eviction, `OlcVersion`-protected frame slots, and mandatory BLAKE3 verification on disk read/write. `PageData` returns an immutable `Arc<Vec<u8>>` payload snapshot. `BufferPoolStats` tracks `hits`, `misses`, `evictions`, `flushes`, `cached_pages`, and `capacity_pages`. Scan paths use `fetch_page_unpinned` to avoid polluting hot frames.

### `FrameBudget`

Process-wide coordinator bounding combined raw page frames and decoded swizzled B+Tree nodes across sibling `BufferPool` instances (`SwizzledNodeCache::evict_clean_nodes`). Uses 64-byte `CachePadded` atomics and leaf mutexes so cross-pool eviction never deadlocks across `evict_guard` locks. Fair-share floors protect each tenant pool's hot root/index pages from a noisy-neighbor full-table scan. `shrink_clean_caches` drops clean frames and unswizzles nodes down to 50% of `max_swizzled_nodes` under RSS pressure.

### `encode_page_frame` / `verify_page_frame`

Every framed page begins with `PAGE_HEADER_LEN = 40` bytes: `[blake3_tag: 16B][page_id: u64][epoch: u64][kind: u8][flags: u8][reserved: u16][payload_len: u32]`. `encode_page_frame` zeros only trailing slack and hashes `&out[16..]` with domain-separated `blake3_page_checksum(page_id, epoch, ...)`. `verify_page_frame` checks `found_id == expected_page_id` (returning `IoError::MisdirectedWrite` on mismatch), validates `PageKind` and `payload_len`, and compares the 128-bit tag in constant time (`dinkydb_sec::ct_eq_fixed`).

### `PageKind`

`#[repr(u8)]` tag identifying page contents inside `.dinky`: `Superblock = 1`, `RowBTreeLeaf = 2`, `RowBTreeInner = 3`, `PaxColumnar = 4`, `BlobExtent = 5`, `BrinSummary = 6`, `FreeList = 7`.

### `OlcVersion`

64-byte cache-line-aligned (`#[repr(align(64))]`) Optimistic Lock Coupling version word (`AtomicU64`). Bit 0 (`1`) marks write-locked (odd = writer active), bit 1 (`2`) marks obsolete/evicted, and each unlock increments by `VERSION_STEP = 4`. Readers pair `read_begin` (`Ordering::Acquire`) with `read_validate` (`fence(Ordering::Acquire)` + `Ordering::Acquire`) so ARM64 Cortex-A76 weak ordering cannot observe torn payloads.

### `BTree`

Persistent swizzled B+Tree (`crates/dinkydb-core/src/btree.rs`) with `Arc<RwLock<CachedNode>>` node caching bounded per-tree (`16..=1024`, capped by `pool.max_swizzled_nodes()`) and globally by `FrameBudget`. Features:

- **Heads & Hints:** `key_head` extracts a 4-byte big-endian prefix `u32`; nodes store `HINT_COUNT = 16` sampled heads searched branchlessly via `dinkydb_hw::search_u32_16` (AVX2/SSE2/NEON).
- **Separator truncation:** `shortest_separator(left_max, right_min)` keeps the minimal prefix satisfying `left_max < sep <= right_min`.
- **Out-of-line blobs:** Values exceeding `INLINE_VALUE_THRESHOLD` (`1024` bytes) store `LeafValue::BlobRef { start_page, byte_len, blake3 }` pointing to `PageKind::BlobExtent` chains.
- **Accelerators:** Direct-pointer Adaptive Hash Index (`AHI_MAX_ENTRIES = 2048`) and lazy `MementoFilter` (`dinkydb-math`) pruning empty `u64`-key range scans.
- **Doc-vs-code note:** Module header mentions 90/10 rightmost-append split while `bulk.rs` packs bulk-loaded nodes at `BULK_FILL_PERCENT = 92`.

### `bulk`

Bottom-up sorted bulk loader (`crates/dinkydb-core/src/bulk.rs`). For empty trees and non-decreasing input, packs `LeafNode` entries at `BULK_FILL_PERCENT = 92` in one linear pass (recomputing hints once per leaf, linking `next_leaf` pointers, deduplicating adjacent duplicate keys last-write-wins), builds parent `InnerNode` levels bottom-up via `shortest_separator`, bulk-populates `MementoFilter`, and flushes once. `CHECKPOINT_BULK_THRESHOLD = 64` switches `StorageEngine::checkpoint` from row-by-row inserts to `bulk_load_sorted`.

### `StorageEngine` / `Transaction`

True multi-writer MVCC engine (`crates/dinkydb-core/src/mvcc.rs`). Uses a checkpointed `BTree` baseline plus a hot `BTreeMap<Vec<u8>, VersionSlot>` overlay storing the latest committed version in place and a `VecDeque<UndoVersion>` backward chain pruned against the active-snapshot watermark.

- **Isolation:** `IsolationMode::Si` detects write-write conflicts (`TxError::WriteConflict`); `IsolationMode::Ssi` additionally tracks read-write antidependencies (`TxError::SerializationFailure`).
- **Row locks:** Pessimistic `SELECT ... FOR SHARE | FOR UPDATE` uses `RowLockKind` (`Shared`, `Exclusive`) and `RowLockWait` (`Wait(Duration)`, `NoWait`, `SkipLocked`), returning `TxError::LockConflict` on contention.
- **Retries:** `TxError::is_retryable()` returns `true` for `WriteConflict`, `SerializationFailure`, and `LockConflict`.

### `GroupCommitWal`

BLAKE3-authenticated Write-Ahead Log (`crates/dinkydb-core/src/wal.rs`). Each frame uses a 41-byte header (`DWAL` magic 4B, `payload_len` 4B, `lsn` 8B, `commit_ts` 8B, 16B BLAKE3 tag over `lsn`/`commit_ts`/kind/payload, `kind` 1B). `WalFrameKind` defines `TxCommitBatch = 1` and `Checkpoint = 2`. `WalOp` records `CreateTable`, `DropTable`, `Put`, and `Delete`. `recover_wal_bytes` validates every frame sequentially in constant time and stops cleanly at the first torn tail, non-monotonic LSN, or corrupt payload, clearing prior batches after a `Checkpoint` marker. `WalStats` tracks `frames_written`, `sync_calls`, `group_batches`, and `bytes_written`.

### `record` codec

Strict typed binary row and key codec (`crates/dinkydb-core/src/record.rs`). `Value` covers `Null`, `Bool`, `Int(i64)`, `Float(f64)`, `Decimal(i128, u8)` (up to `MAX_DECIMAL_SCALE = 28`), `Text(String)`, `Blob(Vec<u8>)`, `Timestamp(i64)`, `Uuid([u8; 16])`, and `Ip(IpAddr)`. Provides exact decimal helpers (`parse_decimal_str`, `format_decimal`, `rescale_decimal`, `normalize_decimal`, `decimal_floor_parts`, `cmp_decimal`, `decimal_digit_count`, `decimal_add`, `decimal_sub`, `decimal_mul`, `decimal_div`, `decimal_rem`, `decimal_to_f64`), order-preserving big-endian key encoders (`encode_u64_key`, `decode_u64_key`, `encode_i64_key`, `decode_i64_key`), and deterministic row encoding (`encode_row`, `decode_row`, `decode_row_projected`).

### `spill`

Spill-safe execution operators (`crates/dinkydb-exec/src/spill.rs`). `DEFAULT_WORK_MEM_BYTES` is `16 MiB`. `TempSpillFile` creates unique self-deleting files under `std::env::temp_dir()` (`dinkydb_spill_<pid>_<label>_<seq>.tmp`) removed on `Drop`. `external_merge_sort` partitions input into sorted runs bounded by `work_mem_bytes` and performs multi-pass K-way merging capped at `MAX_MERGE_FANIN = 32` open FDs. `grace_hash_join` partitions build and probe sides across 4 to 64 files using `dinkydb_math::SimdStdHasher` and joins each partition independently.

### `optimizer`

Rule- and cost-based query optimizer (`crates/dinkydb-exec/src/optimizer.rs`). Maintains `TableStats` (row count, `has_pax`, per-column `HyperLogLog` NDV sketches) and `ColumnStats` (null count, NDV, min, max). Translates SQL ASTs via `build_logical_query` into `LogicalPlan` (`Values`, `Scan`, `LiveView`, `CteScan`, `Derived`, `Filter`, `Join`, `Aggregate`, `Window`, `Project`, `Distinct`, `Sort`, `Limit`, `SetOp`) and optimizes via `optimize_query` into `PhysicalPlan` (including OLTP `PointGet`, `LiveViewScan`, `RTreeScan`, `IndexScan`, `VamanaIndexScan`, `Bm25IndexScan`, PAX pushdown predicates `PaxRangePred`/`PaxLikePred`, and `HashJoin` with Robust Predicate Transfer using `dinkydb_math::BinaryFuse8` semi-join filters). `explain` formats human-readable plans.

## Security, Performance, and Operational Notes

- **Zero `mmap`:** Prevents `SIGBUS` on truncated files and guarantees deterministic RAM ceilings.
- **Torn-write protection:** Both `.dinky` pages and `.wal` frames authenticate headers and payloads with 128-bit BLAKE3 tags checked in constant time.
- **ARM64 memory ordering:** `OlcVersion` uses explicit `Acquire`/`Release` fences so weak ordering on Cortex-A76 cannot pass validation on torn reads.
- **Single-writer safety:** `PosixFileIo::open` holds an advisory OS lock; `open_best_io` never falls back from `WouldBlock`.
- **Unsafe isolation:** Only `dinkydb-io/src/uring.rs` allows `unsafe`, strictly for `AlignedBuf` allocation and `io_uring` SQE submission with `// SAFETY:` proofs.

## Live Diagnostics and Introspection

- Inspect `BufferPool::stats()` (`BufferPoolStats`) for cache hit ratio, misses, evictions, flushes, and resident frame count.
- Inspect `GroupCommitWal::stats()` (`WalStats`) for `frames_written / sync_calls` group-commit coalescing efficiency.
- Run `EXPLAIN <SQL>` via `dinky-client` to verify `PointGet`, index scans, PAX pushdown, and `[HashJoin + RPT BinaryFuse8]` plans.

## Compatibility Deltas and See Also

- `io-uring` requires Linux and enabling the optional `io-uring` Cargo feature; other platforms compile `PosixFileIo` only.
- See also [toml-config.md](./toml-config.md) for runtime tuning knobs and [pax-columnar.md](./pax-columnar.md) for cold columnar compaction.
