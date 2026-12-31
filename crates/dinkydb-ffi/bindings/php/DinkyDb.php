<?php

declare(strict_types=1);

namespace DinkyDb;

use FFI;
use FFI\CData;
use InvalidArgumentException;
use RuntimeException;

/**
 * PHP 8.2+ FFI wrapper around libdinkydb_ffi.so.
 *
 * Requires ext-ffi enabled. Automatically frees JSON buffers returned by
 * dinky_exec_json() / dinky_exec_params_json() and closes the database handle on destruction.
 */
final class DinkyDb
{
    private const CDEF = <<<'CDEF'
        typedef struct DinkyHandle DinkyHandle;
        const char *dinky_version(void);
        DinkyHandle *dinky_open(const char *path_utf8, const char *profile_utf8);
        DinkyHandle *dinky_open_encrypted(const char *path_utf8, const uint8_t *key_ptr, size_t key_len);
        int64_t dinky_rekey(DinkyHandle *handle, const uint8_t *old_key_ptr, size_t old_key_len, const uint8_t *new_key_ptr, size_t new_key_len);
        void dinky_close(DinkyHandle *handle);
        char *dinky_exec_json(DinkyHandle *handle, const char *sql_utf8);
        char *dinky_exec_params_json(DinkyHandle *handle, const char *sql_utf8, const char *params_json_utf8);
        int64_t dinky_checkpoint(DinkyHandle *handle);
        const char *dinky_last_error(void);
        void dinky_free_string(char *ptr);
    CDEF;

    private FFI $ffi;
    private ?CData $handle;

    private function __construct(FFI $ffi, CData $handle)
    {
        $this->ffi = $ffi;
        $this->handle = $handle;
    }

    /**
     * Opens or creates a .dinky database using the specified tuning profile.
     *
     * @param string      $path        Filesystem path to the .dinky database file.
     * @param string      $profile     One of: edge-flash, htap-fast, strict-acid, ephemeral-cache.
     * @param string|null $libraryPath Optional path to libdinkydb_ffi.so (defaults to "libdinkydb_ffi.so").
     */
    public static function open(
        string $path,
        string $profile = 'htap-fast',
        ?string $libraryPath = null,
    ): self {
        $lib = $libraryPath ?? 'libdinkydb_ffi.so';
        $ffi = FFI::cdef(self::CDEF, $lib);

        $handle = $ffi->dinky_open($path, $profile);
        if ($handle === null || FFI::isNull($handle)) {
            $err = self::readLastError($ffi);
            throw new RuntimeException($err !== '' ? $err : 'Failed to open dinkydb database.');
        }

        return new self($ffi, $handle);
    }

    /**
     * Opens or creates an AEAD-encrypted .dinky database using a raw 32-byte key.
     *
     * @param string      $path        Filesystem path to the .dinky database file.
     * @param string      $key32       Raw 32-byte Data Encryption Key.
     * @param string|null $libraryPath Optional path to libdinkydb_ffi.so.
     */
    public static function openEncrypted(
        string $path,
        string $key32,
        ?string $libraryPath = null,
    ): self {
        if (strlen($key32) !== 32) {
            throw new InvalidArgumentException(
                sprintf('dinkydb encryption key must be exactly 32 bytes (got %d).', strlen($key32))
            );
        }

        $lib = $libraryPath ?? 'libdinkydb_ffi.so';
        $ffi = FFI::cdef(self::CDEF, $lib);
        $keyBuf = $ffi->new('uint8_t[32]');
        FFI::memcpy($keyBuf, $key32, 32);

        try {
            $handle = $ffi->dinky_open_encrypted($path, $keyBuf, 32);
        } finally {
            FFI::memset($keyBuf, 0, 32);
        }

        if ($handle === null || FFI::isNull($handle)) {
            $err = self::readLastError($ffi);
            throw new RuntimeException(
                $err !== '' ? $err : 'Failed to open encrypted dinkydb database.'
            );
        }

        return new self($ffi, $handle);
    }

    /**
     * Crash-safely rotates this encrypted database's 32-byte DEK from $oldKey32 to $newKey32.
     *
     * @return int Number of rekeyed pages.
     */
    public function rekey(string $oldKey32, string $newKey32): int
    {
        if (strlen($oldKey32) !== 32) {
            throw new InvalidArgumentException(
                sprintf('old encryption key must be exactly 32 bytes (got %d).', strlen($oldKey32))
            );
        }
        if (strlen($newKey32) !== 32) {
            throw new InvalidArgumentException(
                sprintf('new encryption key must be exactly 32 bytes (got %d).', strlen($newKey32))
            );
        }

        $handle = $this->requireHandle();
        $oldBuf = $this->ffi->new('uint8_t[32]');
        $newBuf = $this->ffi->new('uint8_t[32]');
        FFI::memcpy($oldBuf, $oldKey32, 32);
        FFI::memcpy($newBuf, $newKey32, 32);

        try {
            $pages = (int) $this->ffi->dinky_rekey($handle, $oldBuf, 32, $newBuf, 32);
        } finally {
            FFI::memset($oldBuf, 0, 32);
            FFI::memset($newBuf, 0, 32);
        }

        if ($pages < 0) {
            $err = self::readLastError($this->ffi);
            throw new RuntimeException($err !== '' ? $err : 'dinkydb rekey failed.');
        }

        return $pages;
    }

    /**
     * Returns the native dinkydb library version string.
     */
    public static function version(?string $libraryPath = null): string
    {
        $lib = $libraryPath ?? 'libdinkydb_ffi.so';
        $ffi = FFI::cdef(self::CDEF, $lib);
        $ptr = $ffi->dinky_version();
        if (is_string($ptr)) {
            return $ptr;
        }
        return ($ptr === null || FFI::isNull($ptr)) ? '' : FFI::string($ptr);
    }

    /**
     * Executes one or more SQL statements and returns the decoded JSON response envelope.
     *
     * @return array<string, mixed>
     */
    public function exec(string $sql): array
    {
        $handle = $this->requireHandle();
        $ptr = $this->ffi->dinky_exec_json($handle, $sql);
        if ($ptr === null || FFI::isNull($ptr)) {
            $err = self::readLastError($this->ffi);
            throw new RuntimeException($err !== '' ? $err : 'dinky_exec_json returned null.');
        }

        try {
            $raw = FFI::string($ptr);
        } finally {
            $this->ffi->dinky_free_string($ptr);
        }

        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        return $decoded;
    }

    /**
     * Executes SQL with strictly bound positional (?) or indexed ($1) parameters.
     *
     * Supported parameter values: null, bool, int, float, string, or ['blob_b64' => base64_encode($bytes)].
     *
     * @param list<mixed> $params
     * @return array<string, mixed>
     */
    public function execParams(string $sql, array $params = []): array
    {
        $handle = $this->requireHandle();
        $paramsJson = json_encode(array_values($params), JSON_THROW_ON_ERROR);
        $ptr = $this->ffi->dinky_exec_params_json($handle, $sql, $paramsJson);
        if ($ptr === null || FFI::isNull($ptr)) {
            $err = self::readLastError($this->ffi);
            throw new RuntimeException($err !== '' ? $err : 'dinky_exec_params_json returned null.');
        }

        try {
            $raw = FFI::string($ptr);
        } finally {
            $this->ffi->dinky_free_string($ptr);
        }

        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        return $decoded;
    }

    /**
     * Flushes committed MVCC state into the main .dinky file and truncates the WAL.
     *
     * @return int Number of flushed pages.
     */
    public function checkpoint(): int
    {
        $handle = $this->requireHandle();
        $flushed = (int) $this->ffi->dinky_checkpoint($handle);
        if ($flushed < 0) {
            $err = self::readLastError($this->ffi);
            throw new RuntimeException($err !== '' ? $err : 'dinkydb checkpoint failed.');
        }
        return $flushed;
    }

    /**
     * Returns the calling thread's last recorded error message.
     */
    public function lastError(): string
    {
        return self::readLastError($this->ffi);
    }

    /**
     * Closes the underlying database handle. Safe to call multiple times.
     */
    public function close(): void
    {
        if ($this->handle !== null && !FFI::isNull($this->handle)) {
            $this->ffi->dinky_close($this->handle);
        }
        $this->handle = null;
    }

    public function __destruct()
    {
        $this->close();
    }

    private function requireHandle(): CData
    {
        if ($this->handle === null || FFI::isNull($this->handle)) {
            throw new RuntimeException('DinkyDb handle is already closed.');
        }
        return $this->handle;
    }

    private static function readLastError(FFI $ffi): string
    {
        $ptr = $ffi->dinky_last_error();
        if (is_string($ptr)) {
            return $ptr;
        }
        if ($ptr === null || FFI::isNull($ptr)) {
            return '';
        }
        return FFI::string($ptr);
    }
}
