/*
 * dinkydb C99 ABI header (libdinkydb_ffi.so).
 *
 * Thread safety:
 *   - DinkyHandle operations are internally synchronized and safe across threads,
 *     except dinky_close(), which requires exclusive ownership of the handle.
 *   - dinky_last_error() is thread-local; the returned pointer stays valid until
 *     the next dinkydb call on the same thread.
 *
 * Memory ownership:
 *   - Strings returned by dinky_exec_json() and dinky_exec_params_json() MUST
 *     be released with dinky_free_string().
 *   - Strings returned by dinky_version() and dinky_last_error() are borrowed and
 *     MUST NOT be freed.
 *   - Handles returned by dinky_open() MUST be released once with dinky_close().
 */

#ifndef DINKYDB_H
#define DINKYDB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle to an open dinkydb database and SQL query engine. */
typedef struct DinkyHandle DinkyHandle;

/**
 * Returns a static NUL-terminated UTF-8 string containing the library version.
 * Never returns NULL. Do NOT pass to dinky_free_string().
 */
const char *dinky_version(void);

/**
 * Opens or creates a .dinky database at path_utf8.
 *
 * profile_utf8 may be NULL (defaults to "htap-fast") or one of:
 *   "edge-flash", "htap-fast", "strict-acid", "ephemeral-cache".
 *
 * Returns NULL on failure; inspect dinky_last_error() for details.
 */
DinkyHandle *dinky_open(const char *path_utf8, const char *profile_utf8);

/**
 * Opens or creates an XChaCha20-Poly1305 AEAD-encrypted .dinky database at path_utf8
 * using a 32-byte Data Encryption Key (key_len MUST equal 32).
 *
 * The native library copies the key into a temporary buffer and zeroizes it immediately
 * after constructing encrypted page and WAL wrappers.
 *
 * Returns NULL on failure; inspect dinky_last_error() for details.
 */
DinkyHandle *dinky_open_encrypted(
    const char *path_utf8,
    const uint8_t *key_ptr,
    size_t key_len
);

/**
 * Crash-safely rotates an encrypted database handle's 32-byte DEK from old_key to new_key.
 *
 * Checkpoints committed MVCC state, re-encrypts all pages with fresh 24-byte nonces into a
 * sibling temp file, atomically swaps the .dinky file, and reopens the handle under new_key.
 * Both old_key_len and new_key_len MUST equal 32.
 *
 * Returns rekeyed page count (>= 0) on success, or -1 on error (check dinky_last_error()).
 */
int64_t dinky_rekey(
    DinkyHandle *handle,
    const uint8_t *old_key_ptr,
    size_t old_key_len,
    const uint8_t *new_key_ptr,
    size_t new_key_len
);

/**
 * Closes and frees a handle previously returned by dinky_open().
 * Passing NULL is a safe no-op.
 */
void dinky_close(DinkyHandle *handle);

/**
 * Executes one or more semicolon-separated SQL statements and returns a newly
 * allocated NUL-terminated UTF-8 JSON string:
 *   Success: {"ok":true,"columns":[...],"rows":[...],"rows_affected":N,"affected":N,"last_auto_id":N,"explain":"..."}
 *   Error:   {"ok":false,"error":"..."}
 *
 * Caller MUST free the returned pointer with dinky_free_string().
 */
char *dinky_exec_json(DinkyHandle *handle, const char *sql_utf8);

/**
 * Executes SQL with strictly bound positional (?) or indexed ($1) parameters
 * encoded as a UTF-8 JSON array (null, bool, int, float, string, or
 * {"blob_b64":"..."}). Passing NULL for params_json_utf8 binds no parameters.
 *
 * Returns the same JSON envelope as dinky_exec_json().
 * Caller MUST free the returned pointer with dinky_free_string().
 */
char *dinky_exec_params_json(
    DinkyHandle *handle,
    const char *sql_utf8,
    const char *params_json_utf8
);

/**
 * Checkpoints committed MVCC state into the main .dinky file and truncates WAL.
 * Returns flushed page count (>= 0) on success, or -1 on error (check dinky_last_error()).
 */
int64_t dinky_checkpoint(DinkyHandle *handle);

/**
 * Returns the calling thread's last error message as a NUL-terminated UTF-8 string,
 * or "" if no error is recorded. Borrowed pointer; do NOT pass to dinky_free_string().
 */
const char *dinky_last_error(void);

/**
 * Frees a string previously allocated by dinky_exec_json() or dinky_exec_params_json().
 * Passing NULL is a safe no-op.
 */
void dinky_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* DINKYDB_H */
