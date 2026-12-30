package com.gtfostudios.dinkydb

import java.util.concurrent.atomic.AtomicLong

/**
 * Android / JVM wrapper around `libdinkydb_ffi.so` via JNI.
 *
 * Instances hold a native database handle and should be closed deterministically
 * (for example with Kotlin's `use { ... }` block).
 */
class DinkyDb private constructor(initialHandle: Long) : AutoCloseable {
    private val handle = AtomicLong(initialHandle)

    /**
     * Executes one or more semicolon-separated SQL statements and returns the JSON envelope:
     * `{"ok":true,"columns":[...],"rows":[...],"rows_affected":N,"explain":"..."}`
     * or `{"ok":false,"error":"..."}`.
     */
    fun execJson(sql: String): String {
        val ptr = requireHandle()
        return nativeExecJson(ptr, sql)
    }

    /**
     * Flushes committed MVCC state into the main `.dinky` file and truncates the WAL.
     *
     * @return Number of flushed pages (`>= 0`).
     * @throws IllegalStateException if the checkpoint fails or the handle is closed.
     */
    fun checkpoint(): Long {
        val ptr = requireHandle()
        val flushed = nativeCheckpoint(ptr)
        check(flushed >= 0L) { "dinkydb checkpoint failed" }
        return flushed
    }

    /**
     * Crash-safely rotates this encrypted database's 32-byte DEK from [oldKey32] to [newKey32].
     *
     * Callers should wipe [oldKey32] and [newKey32] (`Arrays.fill(key, 0)`) after calling.
     *
     * @return Number of rekeyed pages (`>= 0`).
     * @throws IllegalArgumentException if either key is not 32 bytes.
     * @throws IllegalStateException if rekeying fails or the handle is closed.
     */
    fun rekey(oldKey32: ByteArray, newKey32: ByteArray): Long {
        require(oldKey32.size == 32) {
            "old encryption key must be exactly 32 bytes (got ${oldKey32.size})"
        }
        require(newKey32.size == 32) {
            "new encryption key must be exactly 32 bytes (got ${newKey32.size})"
        }
        val ptr = requireHandle()
        val pages = nativeRekey(ptr, oldKey32, newKey32)
        check(pages >= 0L) { "dinkydb rekey failed" }
        return pages
    }

    /**
     * Closes the native database handle. Safe to call multiple times.
     */
    override fun close() {
        val ptr = handle.getAndSet(0L)
        if (ptr != 0L) {
            nativeClose(ptr)
        }
    }

    private fun requireHandle(): Long {
        val ptr = handle.get()
        check(ptr != 0L) { "DinkyDb handle is already closed" }
        return ptr
    }

    companion object {
        init {
            System.loadLibrary("dinkydb_ffi")
        }

        /**
         * Returns the native `dinkydb` version string.
         */
        @JvmStatic
        fun version(): String = nativeVersion()

        /**
         * Opens or creates a `.dinky` database at [path] using the requested tuning [profile].
         *
         * Supported profiles: `"edge-flash"`, `"htap-fast"`, `"strict-acid"`, `"ephemeral-cache"`.
         */
        @JvmStatic
        fun open(path: String, profile: String = "htap-fast"): DinkyDb {
            val ptr = nativeOpen(path, profile)
            check(ptr != 0L) { "Failed to open dinkydb database at '$path' with profile '$profile'" }
            return DinkyDb(ptr)
        }

        /**
         * Opens or creates an XChaCha20-Poly1305 AEAD-encrypted `.dinky` database at [path]
         * using a 32-byte raw Data Encryption Key [key32] (for example unwrapped from Android
         * StrongBox / Keystore).
         *
         * Callers should overwrite [key32] (`java.util.Arrays.fill(key32, 0)`) immediately after
         * this call returns.
         */
        @JvmStatic
        fun openEncrypted(path: String, key32: ByteArray): DinkyDb {
            require(key32.size == 32) {
                "dinkydb encryption key must be exactly 32 bytes (got ${key32.size})"
            }
            val ptr = nativeOpenEncrypted(path, key32)
            check(ptr != 0L) { "Failed to open encrypted dinkydb database at '$path'" }
            return DinkyDb(ptr)
        }

        @JvmStatic
        private external fun nativeVersion(): String

        @JvmStatic
        private external fun nativeOpen(path: String, profile: String?): Long

        @JvmStatic
        private external fun nativeOpenEncrypted(path: String, key32: ByteArray): Long

        @JvmStatic
        private external fun nativeRekey(handle: Long, oldKey32: ByteArray, newKey32: ByteArray): Long

        @JvmStatic
        private external fun nativeExecJson(handle: Long, sql: String): String

        @JvmStatic
        private external fun nativeCheckpoint(handle: Long): Long

        @JvmStatic
        private external fun nativeClose(handle: Long)
    }
}
