//! # `gtfo-php` — Zero-Bindgen Rust Zend Engine ABI SDK for Native PHP 8.5+ NTS Extensions
//!
//! **BLUF:** Build native PHP `.so` extensions directly in Rust with zero `bindgen`/`libclang`
//! build-time C-header toolchain overhead. Confines all `unsafe` Zend Engine ABI pointer
//! operations behind compile-time LP64 (`x86_64` & `aarch64`) `size_of`/`offset_of` assertions
//! and `#![deny(unsafe_op_in_unsafe_fn)]`.
//!
//! **Architecture & Patterns Embodied:**
//! - **Shape-Cloned `HashTable`s ([`zend::ShapeTemplate`])**: Builds one prototype Zend associative
//!   array per unique column schema with permanent interned keys + pre-computed DJBX33A hashes,
//!   then `memcpy`s the verified `arHash` + `Bucket` skeleton per row — turning `O(Rows * Cols)`
//!   key hashing into a single memcpy + in-place `zval` stamp.
//! - **Refcounted Dictionary `zend_string` Deduplication**: Allocate one per-request `zend_string`
//!   via [`zend::zstr_alloc_emalloc`] per distinct dictionary entry and share it across rows via
//!   `gc.refcount`, cutting PHP heap usage and enabling pointer-identity `===` fast paths.
//! - **Kernel-Sealed Zero-Copy IPC ([`shm::SealedShmMapping`], `feature = "shm"`)**: On Linux,
//!   seals large (`>= 64 KiB`) bulk payloads with `memfd_create` + `F_SEAL_WRITE | F_SEAL_SHRINK |
//!   F_SEAL_GROW | F_SEAL_SEAL` and passes the fd over `AF_UNIX` `SCM_RIGHTS` so peers map
//!   read-only pages with zero socket buffer copies and zero `SIGBUS` truncation risk.
//!
//! **Anti-Patterns Avoided (Copy Into Your Extension):**
//! - **NEVER** let a Rust panic unwind across `extern "C"` Zend callbacks — wrap every
//!   `PHP_METHOD`/`zif_handler` in `std::panic::catch_unwind` (see [`zend::catch_zend_panic`]).
//! - **NEVER** overwrite `Bucket.val.u2` when stamping values into a [`zend::ShapeTemplate`] row
//!   (`u2` stores Zend's hash collision chain `next` link).
//! - **ALWAYS** reset persistent worker transaction/cursor state in `RSHUTDOWN` to prevent
//!   cross-request state poisoning under `php-fpm`.
//! - **Use `FFI::scope()`** for coarse 1–3 calls/request transforms; use **`gtfo-php` native
//!   `.so` extensions** when an app makes dozens of fine-grained calls/request or constructs
//!   large PHP arrays/objects directly in Zend memory.
//!
//! **Quick Recipe (`Cargo.toml`):**
//! ```toml
//! [lib]
//! crate-type = ["cdylib"]
//!
//! [dependencies]
//! gtfo-php = { version = "0.1", default-features = false, features = ["php85", "shm"] }
//! ```

#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(feature = "php85")]
pub mod zend;

#[cfg(all(feature = "shm", target_os = "linux"))]
pub mod shm;

/// Crate ABI version identifier.
pub const GTFO_PHP_VERSION: &str = env!("CARGO_PKG_VERSION");
