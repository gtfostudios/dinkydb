# PHP and FFI Bindings

This guide explains the four integration paths for calling `dinkydb` from non-Rust runtimes: the native PHP 8.5 Zend extension (`dinkydb.so`), the PHP 8.2+ FFI wrapper, the C99 shared library (`libdinkydb_ffi.so`), and Android/Kotlin JNI.

## Choosing the Right Binding

| Binding | Target Runtime | Best Fit | Transport / ABI |
| :--- | :--- | :--- | :--- |
| Native `dinkydb.so` | PHP 8.5 NTS | Web apps making 15 to 120 queries per request | Direct `DNKY` v2 socket into Zend `zval` memory |
| `DinkyDb.php` FFI | PHP 8.2+ with `ext-ffi` | Quick scripts or embedded `.dinky` access without compiling a Zend extension | `libdinkydb_ffi.so` via C99 JSON ABI |
| `libdinkydb_ffi.so` | C, C++, Go, Python, Zig | Embedded `.dinky` access from any C-ABI caller | C99 header `crates/dinkydb-ffi/include/dinkydb.h` |
| Android JNI | Kotlin / Java on Android | Local embedded `.dinky` storage on mobile | `dinkydb-ffi` built with `--features jni` |

## Minimal Working Setup

Build the C99 / PHP FFI shared library:

```sh
cargo build --release -p dinkydb-ffi
```

For Android JNI bindings, enable the `jni` feature:

```sh
cargo build --release -p dinkydb-ffi --features jni
```

Build the native PHP 8.5 NTS Zend extension:

```sh
cargo build --release -p dinkydb-php
```

Load `libdinkydb_ffi.so` from C using the 9-function C99 ABI (`dinky_version`, `dinky_open`, `dinky_open_encrypted`, `dinky_rekey`, `dinky_close`, `dinky_exec_json`, `dinky_checkpoint`, `dinky_last_error`, `dinky_free_string`):

```c
#include "dinkydb.h"

DinkyHandle *db = dinky_open("app.dinky", "htap-fast");
char *res = dinky_exec_json(db, "SELECT 1 AS ok;");
dinky_free_string(res);
dinky_close(db);
```

## How It Works

The native PHP 8.5 extension (`crates/dinkydb-php`) speaks `DNKY` v2 directly to `dinky serve` and constructs Zend `zval` values and shape-cloned `HashTable` rows without JSON serialization or `pdo_mysql`. It exposes the `DinkyDb\*` namespace (including `Client`, `Cursor`, `Plan`, `WriteReceipt`, `WorkerStats`, `Isolation`, `RowShape`, `Decimal`, `JsonDoc`, `Vector`, and typed error classes) and resets dirty transactions automatically at `RSHUTDOWN`.

The C99 FFI layer (`crates/dinkydb-ffi`) wraps embedded `Database` calls in `catch_unwind` so Rust panics never cross the FFI boundary. Every string returned by `dinky_exec_json` or `dinky_last_error` must be released with `dinky_free_string`.

## Common Pitfalls

Do not mix `PDO` assumptions with `DinkyDb\*`. The native PHP extension intentionally uses its own object model and binary-typed values.

Check the exact header signatures and build requirements in the reference docs before integrating into CI, since `dinkydb.so` targets the PHP 8.5 NTS API (`20250925`).

## See Also

- [[Running dinky serve|Running-dinky-serve]]
- [FFI, JNI, and PHP API Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/ffi-php-apis.md)
- [Native PHP 8.5 Extension Spec](https://github.com/gtfostudios/dinkydb/blob/main/docs/php-extension.md)
