# `dinkydb-php` (`dinkydb.so`) Native Rust Zend PHP 8.5 Extension

- **Target Crate:** `crates/dinkydb-php` (`cdylib` -> `dinkydb.so`)
- **Target Runtime:** PHP 8.5 NTS (`PHP API 20250925`, `API420250925,NTS`, `/usr/lib/php/20250925/dinkydb.so`)
- **Wire Protocol:** Native `DNKY` v2 framed binary protocol (28-byte BLAKE3-authenticated header, default Unix socket `/run/dinkydb/dinkydb-rpc.sock` and TCP `127.0.0.1:3466`)
- **PHP Namespace:** `DinkyDb\*` (original object model with zero `PDO`, `PDOStatement`, `mysqli`, or `SQLite3` naming)
- **Full API Reference:** [docs/reference/ffi-php-apis.md](reference/ffi-php-apis.md)

---

## 1. Summary

PHP's standard database stack (`ext/pdo` + `pdo_mysql` + `mysqlnd`) was built for text-and-packet client/server protocols from the 1990s. Each query pays multiple user-space copies, per-cell string conversion, repeated column-name hashing to build associative arrays, and multi-round-trip statement preparation. It also lacks native types for `VECTOR(dim)` float32 embeddings, 128-bit fixed-point `DECIMAL(p, s)`, dictionary-compressed columnar morsels, and per-frame BLAKE3 integrity tags.

Because `dinkydb` controls both the server (`dinkydb-server`) and the Zend extension (`dinkydb.so`), the extension eliminates those intermediate hops:

1. **Direct `DNKY` to Zend `zval` Materialization:** Integer, float, boolean, timestamp, and null values populate 16-byte Zend `zval` slots directly with zero heap allocations and zero ASCII parsing. Strings allocate once inside PHP's per-request `emalloc` arena.
2. **Dictionary String Refcounting and Columnar Morsels:** Multi-row `ColumnarMorsel` responses decode numeric lanes contiguously and allocate one `zend_string` per unique dictionary entry, bumping `GC_REFCOUNT` across repeated rows.
3. **Worker-Persistent `DNKY` v2 Client State:** Backed by `#![forbid(unsafe_code)]` `dinkydb-wire-client` using vendored crates (`dinkydb-math`, `dinkydb-codec`, `dinkydb-sec`, `dinkydb-net`, and `dinkydb-json-tape`) for W-TinyLFU plan caching, optional `BinaryFuse8` negative filters, BLAKE3 frame verification, SSRF/CIDR confinement, and lock-free worker telemetry.
4. **Deterministic `RSHUTDOWN` Reset:** At request end, `dinkydb.so` checks whether a transaction was left open by an uncaught exception or fatal error and sends `Opcode::ResetSession` (or drops and reconnects the socket) before the FPM worker accepts the next request.

---

## 2. Why a Native Zend Extension Beats PHP `FFI` for Database Queries

PHP `FFI` (`crates/dinkydb-ffi/bindings/php/DinkyDb.php`) is convenient when an application makes a small number of coarse calls per request or embeds `.dinky` files directly in-process without running `dinky serve`.

For high-frequency FPM traffic (15 to 120 queries per HTTP request returning typed rows), `FFI` cannot construct Zend `HashTable` arrays or refcounted `zend_string` values directly inside Rust. The `FFI` path serializes results to JSON across the C ABI and calls `json_decode()` in PHP. The native Zend extension writes `zval` values directly into Zend Engine memory in one pass with zero `libffi` thunk overhead and zero JSON round-trips.

---

## 3. Architecture and Vendored Primitives

```mermaid
flowchart LR
    subgraph FPM["php8.5-fpm Worker (NTS, Persistent State + Per-Request Arena)"]
        PHP["PHP 8.5 App (DinkyDb\\Client / Plan / Cursor)"]
        subgraph EXT["dinkydb.so (Rust Zend Extension)"]
            ZEND["Zend zval Materializer & Refcounted Dict Strings"]
            TINY["dinkydb-math: CountMinSketch W-TinyLFU Plan Cache + BinaryFuse8 Negative Filter"]
            JSON["dinkydb-json-tape: SIMD JSON Validation & Lazy JsonDoc"]
            CODEC["dinkydb-codec: Columnar Morsel Decoder + Bomb-Capped LZ4"]
            SEC["dinkydb-sec + dinkydb-net: BLAKE3 Frame Auth, Socket Jail, CIDR Guard"]
        end
    end

    subgraph SRV["dinkydb.service (Shared FrameBudget, <96 MiB RSS)"]
        UNIX["/run/dinkydb/dinkydb-rpc.sock (0660) or TCP 127.0.0.1:3466"]
        ENG["SharedCatalog + MVCC StorageEngine + CostOptimizer"]
    end

    PHP -->|"Typed binary params"| EXT
    EXT -->|"BLAKE3 DNKY v2 frame"| UNIX
    UNIX -->|"Scalar or ColumnarMorsel"| EXT
    UNIX --> ENG
```

### 3.1 `dinkydb-math` Primitives

| Primitive | Role in `dinkydb.so` |
| :--- | :--- |
| `CountMinSketch` (W-TinyLFU) | Bounds each FPM worker's persistent prepared-plan cache (`256` entries by default) so one-hit dynamic queries do not evict hot route plans. |
| `BinaryFuse8` | Optional epoch-stamped negative lookup filter (`registerNegativeFilter()` / `mightContainKey()`) that rejects missing keys in nanoseconds without a socket round-trip. |
| `SplitMix64` | Decorrelated full-jitter backoff inside `Client::transact()` retries on transient MVCC `ConflictError` collisions. |
| `OnlineStats` + `Log2Histogram` | Lock-free per-worker query latency (`p50`/`p95`/`p99`/`max`), byte counters, and plan-cache hit telemetry exposed via `Client::stats()`. |

### 3.2 `dinkydb-codec` Columnar Morsels and Frame Compression

`DNKY` v2 transfers multi-row results via `ColumnarMorsel` typed lanes (`LANE_ALL_NULL`, `LANE_INT64`, `LANE_FLOAT64`, `LANE_BOOL`, `LANE_DICT_TEXT`, and `LANE_CELLS`). Low-cardinality `TEXT` columns deduplicate strings into a per-morsel dictionary so `dinkydb.so` allocates one `zend_string` per distinct entry and increments `GC_REFCOUNT` across matching rows. Payloads above `4096` bytes can carry `FRAME_FLAG_LZ4` with strict decompression byte ceilings (`16 MiB` frame cap).

### 3.3 `dinkydb-sec` and `dinkydb-net` Security Boundaries

- **128-bit BLAKE3 Frame Tags:** Every `DNKY` v2 request and response frame is verified before allocating Zend memory.
- **Socket and CIDR Confinement:** `ClientPolicy` in `dinkydb-wire-client` confines Unix sockets under `/run/dinkydb` by default and restricts TCP targets against allowed CIDRs (loopback `127.0.0.0/8`, `::1/128` by default).
- **Secret Redaction and Trojan-Source Guard:** `WireClientError` runs `redact_diagnostic()` on error strings, never embeds bound parameters in exception messages, and checks SQL text for bidi/zero-width control characters.
- **Per-Request Query Ceiling (`php.ini`):** `dinkydb.max_queries_per_request` is read via `zend_ini_long` during `on_rinit()` (`0` = unlimited) and can also be overridden per connection with `$db->setMaxQueries(int $max)`. Exceeding the limit throws `DinkyDb\LimitError`.

---

## 4. Actual PHP 8.5 `DinkyDb\*` Class Surface (`crates/dinkydb-php/src/lib.rs`)

All 16 registered classes and enums in `dinkydb.so`:

```php
<?php

declare(strict_types=1);

namespace DinkyDb;

enum Isolation: int
{
    case Snapshot = 0;      // Multi-writer Snapshot Isolation (SI)
    case Serializable = 1;  // Serializable Snapshot Isolation (SSI)
}

enum RowShape: int
{
    case Map = 0;      // Associative array<string, mixed> (default)
    case Tuple = 1;    // Packed positional list<mixed>
    case KeyPair = 2;  // First two columns mapped as col0 => col1
    case Both = 3;     // Both associative keys and positional indices
}

final class Client
{
    public static function unix(
        string $database,
        string $socketPath = '/run/dinkydb/dinkydb-rpc.sock',
        int $timeoutMs = 5_000,
    ): self {}

    public static function tcp(
        string $database,
        string $host = '127.0.0.1',
        int $port = 3466,
        #[\SensitiveParameter] ?string $token = null,
        int $timeoutMs = 5_000,
    ): self {}

    public function useDatabase(string $database): void {}
    public function currentDatabase(): string {}

    public function query(string $sql, array $params = [], RowShape $shape = RowShape::Map): Cursor {}
    public function all(string $sql, array $params = [], RowShape $shape = RowShape::Map): array {}
    public function row(string $sql, array $params = [], RowShape $shape = RowShape::Map): ?array {}
    public function value(string $sql, array $params = [], mixed $default = null): mixed {}
    public function column(string $sql, array $params = [], int $columnIndex = 0): array {}

    public function execute(string $sql, array $params = []): WriteReceipt {}
    public function execAffected(string $sql, array $params = []): int {}
    public function lastAutoId(): int {}

    public function compile(string $sql): Plan {}

    public function begin(Isolation $isolation = Isolation::Snapshot): void {}
    public function commit(): void {}
    public function rollback(): void {}
    public function transact(
        callable $work,
        Isolation $isolation = Isolation::Snapshot,
        int $conflictRetries = 3,
    ): mixed {}
    public function inTransaction(): bool {}

    public function registerNegativeFilter(string $table, array $keys, int $epoch = 0): void {}
    public function mightContainKey(string $table, string $key): bool {}
    public function setMaxQueries(int $maxQueries): void {}

    public function stats(): WorkerStats {}
    public function serverStatus(): array {}
    public function listDatabases(): array {}
}

final class WriteReceipt
{
    public int $affected;
    public int $autoId;
}

final class Plan
{
    public function query(array $params = [], RowShape $shape = RowShape::Map): Cursor {}
    public function all(array $params = [], RowShape $shape = RowShape::Map): array {}
    public function row(array $params = [], RowShape $shape = RowShape::Map): ?array {}
    public function value(array $params = [], mixed $default = null): mixed {}
    public function column(array $params = [], int $columnIndex = 0): array {}
    public function execute(array $params = []): WriteReceipt {}
    public function execAffected(array $params = []): int {}
    public function close(): void {}
}

final class Cursor implements \Iterator, \Countable
{
    public function all(): array {}
    public function nextRow(): ?array {}
    public function column(int $columnIndex = 0): array {}
    public function columns(): array {}
    public function count(): int {}
    public function current(): mixed {}
    public function key(): int {}
    public function next(): void {}
    public function rewind(): void {}
    public function valid(): bool {}
}

final class Vector
{
    public static function fromArray(array $floats): self {}
    public static function fromPackedF32(string $littleEndianBytes): self {}
    public function dimension(): int {}
    public function toPackedF32(): string {}
    public function toArray(): array {}
    public function cosineSimilarity(self $other): float {}
    public function l2Distance(self $other): float {}
}

final class Decimal implements \Stringable
{
    public static function parse(string $exact): self {}
    public function scale(): int {}
    public function add(self $other): self {}
    public function sub(self $other): self {}
    public function mul(self $other, int $roundScale): self {}
    public function format(int $scale = -1): string {}
    public function __toString(): string {}
}

final class JsonDoc implements \Stringable
{
    public static function parse(string $json): self {}
    public function at(string $pointer): mixed {}
    public function select(string $jsonPath): array {}
    public function toCanonicalJcs(): string {}
    public function toArray(): array {}
    public function __toString(): string {}
}

final class WorkerStats
{
    // 13 worker telemetry properties plus toArray(): array
    public function toArray(): array {}
}

class Error extends \RuntimeException
{
    public string $sqlState;
    public function sqlState(): string {}
}
final class ConnectionError extends Error {}
final class SyntaxError extends Error {}
final class ConstraintError extends Error {}
final class ConflictError extends Error {}
final class LimitError extends Error {}
```

### 4.1 Scalar Fast Path (`Client::value()`)

Calling `$db->value('SELECT COUNT(*) FROM items WHERE tag = ?', ['news'])` sends `Opcode::QueryScalar`. The server replies with a 37-byte scalar frame (28-byte header + 1-byte type tag + 8-byte `i64`), and `dinkydb.so` returns the integer directly without allocating a `Cursor`, column metadata, or an intermediate PHP array.

---

## 5. Lifecycle, Safety Boundaries, and Deployment

- **Two-Crate Split:** `dinkydb-wire-client` is `#![forbid(unsafe_code)]`; `dinkydb-php` uses `#![deny(unsafe_op_in_unsafe_fn)]` and confines `unsafe` strictly to Zend C-ABI entry points wrapped in `std::panic::catch_unwind`.
- **Lifecycle Hooks:** `MINIT` registers the 16 `DinkyDb\*` classes; `RINIT` reads `dinkydb.max_queries_per_request` and resets per-request counters; `RSHUTDOWN` sends `Opcode::ResetSession` if a transaction remained dirty; `MSHUTDOWN` drops persistent sockets cleanly.
- **INI Configuration:** Enable the compiled `dinkydb.so` in `/etc/php/8.5/mods-available/dinkydb.ini`:
  ```ini
  extension=dinkydb.so
  ; 0 disables the per-request ceiling; set a positive integer to trip DinkyDb\LimitError.
  dinkydb.max_queries_per_request=0
  ```
- **AppArmor / Permissions:** Grant `mr` on `/usr/lib/php/20250925/dinkydb.so` and `rw` on `/run/dinkydb/dinkydb-rpc.sock` when running PHP-FPM under AppArmor.

---

## 6. Verified ARM64 Benchmark Results (ARM64 Cortex-A76, `dinkydb 0.4.2`, PHP 8.5.4 NTS)

Measured head-to-head via `php ./bench_dinkydb_php.php` comparing `DinkyDb\Client` (`unix:///run/dinkydb/dinkydb-rpc.sock`) against `PDO` + `pdo_mysql` (`unix:///run/dinkydb/dinkydb.sock`) against the same `dinkydb.service` daemon:

| Workload | `PDO` + `pdo_mysql` (`mysqlnd`) | `dinkydb.so` (`DNKY` v2) | Measured Gain |
| :--- | :--- | :--- | :--- |
| 1a. Scalar Lookup (5,000 iters, socket `Client::value()`) | `7,499.28 ms` (`667 QPS`) | `2,109.97 ms` (`2,370 QPS`) | `3.55x` faster |
| 1b. Scalar Lookup (5,000 iters, 50% negative with `BinaryFuse8`) | `7,499.28 ms` (`667 QPS`) | `1,068.95 ms` (`4,677 QPS`) | `7.02x` faster |
| 2. Hot 1-Row 18-Column User Fetch (3,000 iters) | `5,243.82 ms` (`1,747.9 us/req`) | `1,321.74 ms` (`440.6 us/req`) | `3.97x` faster |
| 3. 1,000-Row 14-Column Feed Scan (200 iters) | `2,501.57 ms`, `1,306 KiB` PHP RAM | `1,563.31 ms`, `755 KiB` PHP RAM | `42.2%` less PHP RAM, `1.60x` faster |
| 4. Top-20 `VECTOR(768)` Semantic Rank (500 iters) | `2,644.25 ms` (JSON float text) | `451.11 ms` (`DinkyDb\Vector` packed `f32`) | `5.86x` faster |
| 5. Transactional Counter (500 committed txns) | `306.07 ms` | `283.69 ms` (`Client::transact()`) | `1.08x` faster (`99.8%` W-TinyLFU plan hit rate) |
