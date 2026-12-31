# ffi-php-apis

Reference for the `dinkydb` C99 ABI (`libdinkydb_ffi.so`), PHP 8.2+ FFI wrapper (`DinkyDb.php`), optional Android/Kotlin JNI bridge (`--features jni`), and native Rust PHP 8.5 NTS Zend extension (`dinkydb.so`).

- **Kind:** API
- **Status:** Built-in (optional feature jni; separate cdylibs dinkydb-ffi, dinkydb-php)
- **AI Spec:** [docs/ai/reference/ffi-php-apis.txt](../ai/reference/ffi-php-apis.txt)

## Overview

Non-Rust callers integrate with `dinkydb` through two separate `cdylib` crates:

- **`dinkydb-ffi` (`libdinkydb_ffi.so`):** Exposes 9 C99 ABI functions declared in `crates/dinkydb-ffi/include/dinkydb.h`, a PHP 8.2+ `ext-ffi` wrapper at `crates/dinkydb-ffi/bindings/php/DinkyDb.php`, and 7 optional Kotlin/Android JNI entry points in `crates/dinkydb-ffi/src/jni_bridge.rs` behind `--features jni`. All boundary functions guard against unwinding with `std::panic::catch_unwind`.
- **`dinkydb-php` (`dinkydb.so`):** Native Rust Zend extension targeting PHP 8.5 NTS (`API20250925,NTS`) over the `DNKY` v2 framed binary protocol (`dinkydb-wire-client`). It registers 16 classes under `DinkyDb\*` with direct `zval` materialization, shape-cloned `HashTable`s, refcounted dictionary `zend_string`s, Linux `memfd` zero-copy bulk transport, and `RSHUTDOWN` session reset protection.

For the full design specification and ARM64 benchmark results of the native PHP 8.5 extension, see [docs/php-extension.md](../php-extension.md).

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| :--- | :--- | :--- | :--- | :--- |
| `dinky_version` | `const char *dinky_version(void)` | C99 ABI static version string (borrowed) | None | None |
| `dinky_open` | `DinkyHandle *dinky_open(const char *path_utf8, const char *profile_utf8)` | C99 ABI open/create database | `profile = "htap-fast"` | None |
| `dinky_open_encrypted` | `DinkyHandle *dinky_open_encrypted(const char *path_utf8, const uint8_t *key_ptr, size_t key_len)` | C99 ABI open/create AEAD DB (`key_len == 32`) | None | None |
| `dinky_rekey` | `int64_t dinky_rekey(DinkyHandle *handle, const uint8_t *old_key_ptr, size_t old_key_len, const uint8_t *new_key_ptr, size_t new_key_len)` | C99 ABI atomic DEK rotation | None | None |
| `dinky_close` | `void dinky_close(DinkyHandle *handle)` | C99 ABI close and free handle (`NULL` safe) | None | None |
| `dinky_exec_json` | `char *dinky_exec_json(DinkyHandle *handle, const char *sql_utf8)` | C99 ABI SQL execution returning heap JSON | None | None |
| `dinky_checkpoint` | `int64_t dinky_checkpoint(DinkyHandle *handle)` | C99 ABI flush MVCC state and truncate WAL | None | None |
| `dinky_last_error` | `const char *dinky_last_error(void)` | C99 ABI thread-local error message (borrowed) | `""` | None |
| `dinky_free_string` | `void dinky_free_string(char *ptr)` | C99 ABI free string from `dinky_exec_json` | None | None |
| `DinkyDb::open` | `public static function open(string $path, string $profile = 'htap-fast', ?string $libraryPath = null): self` | PHP 8.2+ FFI wrapper | `'htap-fast'`, `'libdinkydb_ffi.so'` | None |
| `DinkyDb::openEncrypted` | `public static function openEncrypted(string $path, string $key32, ?string $libraryPath = null): self` | PHP 8.2+ FFI wrapper (32-byte key) | `'libdinkydb_ffi.so'` | None |
| `DinkyDb::rekey` | `public function rekey(string $oldKey32, string $newKey32): int` | PHP 8.2+ FFI wrapper atomic DEK rotation | None | None |
| `DinkyDb::version` | `public static function version(?string $libraryPath = null): string` | PHP 8.2+ FFI wrapper | `'libdinkydb_ffi.so'` | None |
| `DinkyDb::exec` | `public function exec(string $sql): array` | PHP 8.2+ FFI wrapper decoded JSON envelope | None | None |
| `DinkyDb::checkpoint` | `public function checkpoint(): int` | PHP 8.2+ FFI wrapper flush and truncate WAL | None | None |
| `DinkyDb::lastError` | `public function lastError(): string` | PHP 8.2+ FFI wrapper thread-local error | `""` | None |
| `DinkyDb::close` | `public function close(): void` | PHP 8.2+ FFI wrapper (also called in `__destruct`) | None | None |
| `Java_com_gtfostudios_dinkydb_DinkyDb_nativeVersion` | `extern "system" fn(..., _class) -> jstring` | JNI (`--features jni`) | None | `--features jni` |
| `Java_com_gtfostudios_dinkydb_DinkyDb_nativeOpen` | `extern "system" fn(..., path, profile) -> jlong` | JNI (`--features jni`) | `profile = "htap-fast"` | `--features jni` |
| `Java_com_gtfostudios_dinkydb_DinkyDb_nativeOpenEncrypted` | `extern "system" fn(..., path, key32) -> jlong` | JNI (`--features jni`) | None | `--features jni` |
| `Java_com_gtfostudios_dinkydb_DinkyDb_nativeRekey` | `extern "system" fn(..., handle_ptr, old_key32, new_key32) -> jlong` | JNI (`--features jni`) | None | `--features jni` |
| `Java_com_gtfostudios_dinkydb_DinkyDb_nativeExecJson` | `extern "system" fn(..., handle_ptr, sql) -> jstring` | JNI (`--features jni`) | None | `--features jni` |
| `Java_com_gtfostudios_dinkydb_DinkyDb_nativeCheckpoint` | `extern "system" fn(..., handle_ptr) -> jlong` | JNI (`--features jni`) | None | `--features jni` |
| `Java_com_gtfostudios_dinkydb_DinkyDb_nativeClose` | `extern "system" fn(..., handle_ptr)` | JNI (`--features jni`) | None | `--features jni` |
| `DinkyDb\Client` | `final class Client` | Native PHP 8.5 Zend extension (`dinkydb.so`) | `/run/dinkydb/dinkydb-rpc.sock`, `127.0.0.1:3466` | `dinkydb.so` |
| `DinkyDb\Cursor` | `final class Cursor implements \Iterator, \Countable` | Native PHP 8.5 streaming/morsel result cursor | None | `dinkydb.so` |
| `DinkyDb\Plan` | `final class Plan` | Native PHP 8.5 compiled statement handle | None | `dinkydb.so` |
| `DinkyDb\WriteReceipt` | `final class WriteReceipt` | Native PHP 8.5 write result (`affected`, `autoId`) | None | `dinkydb.so` |
| `DinkyDb\WorkerStats` | `final class WorkerStats` | Native PHP 8.5 worker telemetry snapshot | None | `dinkydb.so` |
| `DinkyDb\Isolation` | `enum Isolation: int` | Native PHP 8.5 backed enum (`Snapshot`, `Serializable`) | `Snapshot` (0) | `dinkydb.so` |
| `DinkyDb\RowShape` | `enum RowShape: int` | Native PHP 8.5 backed enum (`Map`, `Tuple`, `KeyPair`, `Both`) | `Map` (0) | `dinkydb.so` |
| `DinkyDb\Decimal` | `final class Decimal implements \Stringable` | Native PHP 8.5 exact 128-bit scaled decimal | None | `dinkydb.so` |
| `DinkyDb\JsonDoc` | `final class JsonDoc implements \Stringable` | Native PHP 8.5 lazy SIMD JSONB tape handle | None | `dinkydb.so` |
| `DinkyDb\Vector` | `final class Vector` | Native PHP 8.5 packed float32 embedding vector | None | `dinkydb.so` |
| `DinkyDb\Error` | `class Error extends \RuntimeException` | Native PHP 8.5 base exception (`$sqlState`, `sqlState()`) | `"HY000"` | `dinkydb.so` |
| `DinkyDb\ConnectionError` | `final class ConnectionError extends Error` | Native PHP 8.5 connection/socket failure | None | `dinkydb.so` |
| `DinkyDb\ConflictError` | `final class ConflictError extends Error` | Native PHP 8.5 MVCC write/serialization conflict | None | `dinkydb.so` |
| `DinkyDb\ConstraintError` | `final class ConstraintError extends Error` | Native PHP 8.5 UNIQUE/FK/CHECK/NOT NULL error | None | `dinkydb.so` |
| `DinkyDb\SyntaxError` | `final class SyntaxError extends Error` | Native PHP 8.5 SQL syntax or argument error | None | `dinkydb.so` |
| `DinkyDb\LimitError` | `final class LimitError extends Error` | Native PHP 8.5 frame or query-cap limit error | None | `dinkydb.so` |
| `dinkydb.max_queries_per_request` | `zend_ini_long("dinkydb.max_queries_per_request", ...)` | Optional PHP INI / `-d` per-request query cap | `0` (unlimited) | `php.ini` / `-d` |

## Concise Examples

C99 ABI (`dinkydb.h`):

```c
#include "dinkydb.h"
#include <stdio.h>

int main(void) {
    DinkyHandle *db = dinky_open("app.dinky", "htap-fast");
    if (!db) {
        fprintf(stderr, "open error: %s\n", dinky_last_error());
        return 1;
    }
    char *json = dinky_exec_json(db, "SELECT 1 + 1 AS total");
    puts(json);
    dinky_free_string(json);
    dinky_checkpoint(db);
    dinky_close(db);
    return 0;
}
```

PHP 8.2+ FFI wrapper (`crates/dinkydb-ffi/bindings/php/DinkyDb.php`):

```php
<?php
declare(strict_types=1);
require_once __DIR__ . '/DinkyDb.php';

use DinkyDb\DinkyDb;

$db = DinkyDb::open('/var/lib/app/app.dinky', 'edge-flash', '/usr/lib/libdinkydb_ffi.so');
$res = $db->exec("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT); INSERT INTO kv VALUES ('a', '1'); SELECT * FROM kv");
print_r($res['rows']);
$db->checkpoint();
$db->close();
```

Native PHP 8.5 Zend extension (`dinkydb.so`):

```php
<?php
declare(strict_types=1);

use DinkyDb\{Client, Isolation, RowShape, Vector};

$db = Client::unix('app_main'); // default /run/dinkydb/dinkydb-rpc.sock
$count = (int) $db->value('SELECT COUNT(*) FROM items WHERE status = ?', ['active']);
$rows = $db->all('SELECT id, title FROM items LIMIT 50', [], RowShape::Tuple);

$receipt = $db->transact(
    fn () => $db->execute('UPDATE counters SET n = n + 1 WHERE name = ?', ['hits']),
    Isolation::Snapshot,
    3,
);
echo "updated={$receipt->affected} count={$count} rows=" . count($rows) . "\n";
```

## Item Reference

### `dinky_version`

Returns a static NUL-terminated UTF-8 version string. Never returns `NULL`. Borrowed pointer; callers must not pass it to `dinky_free_string`.

### `dinky_open`

Opens or creates a `.dinky` database at `path_utf8`. Passing `NULL` or `""` for `profile_utf8` selects `"htap-fast"`. Supported profile strings are `"edge-flash"`, `"htap-fast"`, `"strict-acid"`, and `"ephemeral-cache"`. Returns `NULL` on failure; read `dinky_last_error()`.

### `dinky_open_encrypted`

Opens or creates an XChaCha20-Poly1305 AEAD-encrypted `.dinky` database using a raw 32-byte Data Encryption Key (`key_len` must equal `32`). Copies the key into a stack buffer and zeroizes temporary copies before returning. Returns `NULL` on failure.

### `dinky_rekey`

Checkpoints committed MVCC state, re-encrypts all pages with fresh 24-byte nonces into a sibling temp file, atomically swaps the `.dinky` file, truncates the sibling WAL, and reopens the live handle under `new_key`. Both `old_key_len` and `new_key_len` must equal `32`. Only works on handles opened via `dinky_open_encrypted`. Returns rekeyed page count (`>= 0`) or `-1` on error.

### `dinky_close`

Closes and frees a `DinkyHandle` previously returned by `dinky_open` or `dinky_open_encrypted`. Passing `NULL` is a safe no-op. Requires exclusive ownership (no concurrent calls on the handle).

### `dinky_exec_json`

Executes one or more semicolon-separated SQL statements and returns a newly allocated NUL-terminated UTF-8 JSON string.

- **Success envelope:** `{"ok":true,"columns":[...],"rows":[...],"rows_affected":N,"explain":"..."}`
- **Error envelope:** `{"ok":false,"error":"..."}`

Value encoding maps `Null` to `null`, `Bool` to boolean, `Int` and `Timestamp` to JSON numbers, `Float` to number (`NaN`/`Infinity` degrade to `null`), `Decimal` to formatted string, `Blob` to lowercase hex string, `Uuid` to hyphenated UUID string, and `Ip` to string. Callers must release the returned pointer with `dinky_free_string`.

### `dinky_checkpoint`

Flushes committed MVCC state into the main `.dinky` file and truncates the WAL cleanly. Returns flushed page count (`>= 0`) or `-1` on error.

### `dinky_last_error`

Returns a thread-local NUL-terminated UTF-8 error string, or `""` when no error is recorded. Remains valid until the next `dinkydb` call on the same thread. Borrowed pointer; callers must not pass it to `dinky_free_string`.

### `dinky_free_string`

Releases a string returned by `dinky_exec_json`. Passing `NULL` is a safe no-op. Never pass pointers returned by `dinky_version` or `dinky_last_error`.

### `DinkyDb::open`

Static constructor in `crates/dinkydb-ffi/bindings/php/DinkyDb.php` wrapping `dinky_open`. Throws `RuntimeException` on failure. Defaults `$profile` to `'htap-fast'` and `$libraryPath` to `'libdinkydb_ffi.so'`.

### `DinkyDb::openEncrypted`

Static constructor wrapping `dinky_open_encrypted`. Validates `strlen($key32) === 32` (`InvalidArgumentException` otherwise), copies the key into a temporary `uint8_t[32]` buffer, and clears it with `FFI::memset(..., 0, 32)` inside `finally`.

### `DinkyDb::rekey`

Instance method wrapping `dinky_rekey`. Validates both keys are 32 bytes, zeroes both temporary FFI key buffers in `finally`, and returns the rekeyed page count or throws `RuntimeException`.

### `DinkyDb::version`

Static method returning the native library version from `dinky_version`.

### `DinkyDb::exec`

Instance method calling `dinky_exec_json`, copying the string with `FFI::string`, freeing the native buffer inside `finally` via `dinky_free_string`, and decoding JSON with `JSON_THROW_ON_ERROR`. Returns `array<string, mixed>`.

### `DinkyDb::checkpoint`

Instance method wrapping `dinky_checkpoint`. Returns flushed page count or throws `RuntimeException` on negative return.

### `DinkyDb::lastError`

Instance method returning the calling thread's last error string via `dinky_last_error`.

### `DinkyDb::close`

Instance method calling `dinky_close` once and setting `$this->handle = null`. Safe to call multiple times; also invoked by `__destruct`.

### `Java_com_gtfostudios_dinkydb_DinkyDb_nativeVersion`

JNI export (compiled with `--features jni`) for `DinkyDb.nativeVersion() -> String`. Returns the crate version string.

### `Java_com_gtfostudios_dinkydb_DinkyDb_nativeOpen`

JNI export for `DinkyDb.nativeOpen(path: String, profile: String?) -> Long`. Returns an opaque handle encoded as `jlong`, or `0` on failure.

### `Java_com_gtfostudios_dinkydb_DinkyDb_nativeOpenEncrypted`

JNI export for `DinkyDb.nativeOpenEncrypted(path: String, key32: ByteArray) -> Long`. Zeroizes temporary native key copies before returning. Returns `0` on failure.

### `Java_com_gtfostudios_dinkydb_DinkyDb_nativeRekey`

JNI export for `DinkyDb.nativeRekey(handle: Long, oldKey32: ByteArray, newKey32: ByteArray) -> Long`. Returns rekeyed page count (`>= 0`) or `-1` on error.

### `Java_com_gtfostudios_dinkydb_DinkyDb_nativeExecJson`

JNI export for `DinkyDb.nativeExecJson(handle: Long, sql: String) -> String`. Returns the same JSON envelope as `dinky_exec_json`.

### `Java_com_gtfostudios_dinkydb_DinkyDb_nativeCheckpoint`

JNI export for `DinkyDb.nativeCheckpoint(handle: Long) -> Long`. Returns flushed pages (`>= 0`) or `-1` on error.

### `Java_com_gtfostudios_dinkydb_DinkyDb_nativeClose`

JNI export for `DinkyDb.nativeClose(handle: Long)`. Passing `0` is a safe no-op.

### `DinkyDb\Client`

Final non-serializable connection handle registered in `crates/dinkydb-php/src/lib.rs` (24 methods).

- **Static factories:** `unix(string $database, ?string $socketPath = '/run/dinkydb/dinkydb-rpc.sock', int $timeoutMs = 5000): Client`, `tcp(string $database, ?string $host = '127.0.0.1', int $port = 3466, ?string $token = null, int $timeoutMs = 5000): Client`.
- **Database switching:** `useDatabase(string $database): void`, `currentDatabase(): string`, `listDatabases(): array`.
- **Queries:** `query(string $sql, array $params = [], RowShape $shape = RowShape::Map): Cursor`, `all(string $sql, array $params = [], RowShape $shape = RowShape::Map): array`, `row(string $sql, array $params = []): ?array`, `value(string $sql, array $params = [], mixed $default = null): mixed`, `column(string $sql, array $params = []): array`.
- **Writes and plans:** `execute(string $sql, array $params = []): WriteReceipt`, `execAffected(string $sql, array $params = []): int`, `lastAutoId(): int`, `compile(string $sql): Plan`.
- **Transactions:** `begin(Isolation $isolation = Isolation::Snapshot): void`, `commit(): void`, `rollback(): void`, `inTransaction(): bool`, `transact(callable $work, Isolation $isolation = Isolation::Snapshot, int $conflictRetries = 3): mixed`.
- **Filters, limits, and telemetry:** `registerNegativeFilter(...)`, `mightContainKey(string $tag, string|int $key, int $epoch = ...): bool`, `setMaxQueries(int $maxQueries): void`, `serverStatus(): array`, `stats(): WorkerStats`.

### `DinkyDb\Cursor`

Final non-serializable result cursor implementing `\Iterator` and `\Countable`. Methods: `all(RowShape $shape = RowShape::Map): array`, `nextRow(RowShape $shape = RowShape::Map): ?array`, `column(int $columnIndex = 0): array`, `columns(): array`, `count(): int`, `current(): mixed`, `key(): mixed`, `next(): void`, `rewind(): void`, `valid(): bool`.

### `DinkyDb\Plan`

Final non-serializable reusable server-compiled statement handle returned by `Client::compile()`. Methods: `query(array $params = [], RowShape $shape = RowShape::Map): Cursor`, `all(array $params = [], RowShape $shape = RowShape::Map): array`, `row(array $params = [], RowShape $shape = RowShape::Map): ?array`, `value(array $params = [], mixed $default = null): mixed`, `column(array $params = [], int $columnIndex = 0): array`, `execute(array $params = []): WriteReceipt`, `sql(): string`, `paramCount(): int`.

### `DinkyDb\WriteReceipt`

Final class returned by `Client::execute()` and `Plan::execute()`. Exposes public integer properties `$affected` and `$autoId`.

### `DinkyDb\WorkerStats`

Final class returned by `Client::stats()`. Exposes public integer properties `$queries`, `$planHits`, `$planMisses`, `$p50Us`, `$p95Us`, `$p99Us`, `$bytesSent`, `$bytesReceived`, `$reconnects`, `$rshutdownResets`, public float properties `$hitRatio`, `$meanUs`, `$maxUs`, and method `toArray(): array`.

### `DinkyDb\Isolation`

Native PHP 8.5 int-backed enum with cases `Snapshot = 0` and `Serializable = 1`.

### `DinkyDb\RowShape`

Native PHP 8.5 int-backed enum with cases `Map = 0`, `Tuple = 1`, `KeyPair = 2`, and `Both = 3`.

### `DinkyDb\Decimal`

Final class implementing `\Stringable` for exact 128-bit scaled fixed-point decimals. Methods: `parse(string $exact): Decimal`, `add(Decimal $other): Decimal`, `sub(Decimal $other): Decimal`, `mul(Decimal $other, int $roundScale): Decimal`, `format(int $scale = -1): string`, `scale(): int`, `__toString(): string`.

### `DinkyDb\JsonDoc`

Final class implementing `\Stringable` wrapping a lazy SIMD JSON tape document (`dinkydb-json-tape`). Methods: `parse(string $json): JsonDoc`, `at(string $pointer): mixed` (RFC 6901), `select(string $jsonPath): array` (RFC 9535), `toCanonicalJcs(): string`, `toArray(): array`, `__toString(): string`.

### `DinkyDb\Vector`

Final class storing packed IEEE-754 float32 embedding vectors. Methods: `fromArray(array $floats): Vector`, `fromPackedF32(string $littleEndianBytes): Vector`, `dimension(): int`, `toPackedF32(): string`, `toArray(): array`, `cosineSimilarity(Vector $other): float`, `l2Distance(Vector $other): float`.

### `DinkyDb\Error`

Base exception class extending `\RuntimeException`. Declares protected property `$sqlState` (default `"HY000"`) and public method `sqlState(): string`.

### `DinkyDb\ConnectionError`

Final subclass of `DinkyDb\Error` thrown on socket, transport, or endpoint confinement failures.

### `DinkyDb\ConflictError`

Final subclass of `DinkyDb\Error` thrown on MVCC `WriteConflict`, SSI `SerializationFailure`, or lock conflicts.

### `DinkyDb\ConstraintError`

Final subclass of `DinkyDb\Error` thrown on `UNIQUE`, `FOREIGN KEY`, `CHECK`, or `NOT NULL` violations.

### `DinkyDb\SyntaxError`

Final subclass of `DinkyDb\Error` thrown on SQL syntax errors or invalid PHP method arguments.

### `DinkyDb\LimitError`

Final subclass of `DinkyDb\Error` thrown on frame-size ceilings or `max_queries_per_request` circuit breaker trips.

### `dinkydb.max_queries_per_request`

Read via `zend_ini_long("dinkydb.max_queries_per_request", 31, false)` inside `WorkerState::on_rinit()` (`crates/dinkydb-php/src/lib.rs:110`). Values `> 0` enforce a per-request query ceiling on every session in the worker; `0` (or unset) means unlimited. `MODULE_ENTRY.ini_entry` is currently `ptr::null()`, so no formal `PHP_INI_BEGIN` registration table is emitted; pass `-d dinkydb.max_queries_per_request=N`, set it in `php.ini`, or call `Client::setMaxQueries(int $maxQueries)`.

## Security, Performance, and Operational Notes

- **Panic safety:** Every `extern "C"` function in `crates/dinkydb-ffi/src/lib.rs`, every JNI export in `crates/dinkydb-ffi/src/jni_bridge.rs`, and every Zend method handler in `crates/dinkydb-php/src/lib.rs` wraps execution in `std::panic::catch_unwind` so Rust panics never unwind across FFI.
- **Thread safety (`dinkydb-ffi`):** `DinkyHandle` wraps its `Database` and `QueryEngine` inside a `Mutex<InnerState>`, making calls safe across threads except `dinky_close`, which requires exclusive ownership. `dinky_last_error` is thread-local.
- **Key hygiene:** `dinky_open_encrypted`, `dinky_rekey`, `nativeOpenEncrypted`, `nativeRekey`, and `DinkyDb::openEncrypted` / `rekey` zeroize temporary key buffers on both success and failure.
- **PHP worker session cap:** `dinkydb-php` caches up to `MAX_CONNECTED_SESSIONS_PER_WORKER = 16` persistent sessions per FPM worker, resetting dirty transactions/cursors on `RSHUTDOWN`.
- **Shape cloning and dictionary refcounting:** `materialize_morsel_all` in `crates/dinkydb-php/src/zend.rs` clones a pre-hashed `ShapeTemplate` for `RowShape::Map` results and assigns one shared refcounted `zend_string` per unique `DictText` dictionary entry across matching rows.

## Live Diagnostics and Introspection

- Call `dinky_last_error()` (or `DinkyDb::lastError()`) immediately after a `NULL` or `-1` return from `dinkydb-ffi`.
- Inspect `dinkydb.so` extension metadata via `php --ri dinkydb` (`zm_info_dinkydb` prints version, wire protocol, default RPC socket/port, and active engines).
- Call `$client->stats()` (returning `DinkyDb\WorkerStats`) or `$client->serverStatus()` inside PHP 8.5 for per-worker query latency percentiles (`p50Us`, `p95Us`, `p99Us`, `meanUs`, `maxUs`), W-TinyLFU plan-cache hit ratio, bytes transferred, reconnects, and `rshutdownResets`.

## Compatibility Deltas and See Also

- `docs/php-extension.md` describes the earlier design spec; several details differ in `crates/dinkydb-php/src/lib.rs` (for example `RowShape` has `Map`, `Tuple`, `KeyPair`, `Both` instead of `LazyRecord`; `Cursor` implements `\Iterator` rather than `\IteratorAggregate`; `WriteReceipt` exposes `affected` and `autoId` without `$returning`; default socket/port are `/run/dinkydb/dinkydb-rpc.sock` and `127.0.0.1:3466`; `timeoutMs` defaults to `5000`; and only `dinkydb.max_queries_per_request` is read via `zend_ini_long`).
- See [rust-api.md](rust-api.md) for the underlying Rust `Database` and `QueryEngine` APIs.
- See [server-wire.md](server-wire.md) and [wire-client.md](wire-client.md) for the `DNKY` v2 protocol and client library used by `dinkydb.so`.
- See [docs/php-extension.md](../php-extension.md) for architecture notes and ARM64 benchmark figures.
