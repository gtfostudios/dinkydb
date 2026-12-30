//! Format & codec detection (magic bytes + right-to-left extension chain).
//!
//! Handles compound extensions (`.tar.zst`, `.tgz`, `.tar.gz`, `.tzst`, `.tlz4`, `.txz`, `.tbz2`)
//! and accurately distinguishes Zstd frames from LZ4 frames and `.sqsh` v1 containers.

use std::path::Path;

#[cfg(feature = "full")]
use serde::{Deserialize, Serialize};

/// Stream compression codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "full", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "full", serde(rename_all = "lowercase"))]
pub enum Codec {
    Store,
    Gzip,
    Deflate,
    Zlib,
    Zstd,
    Lz4,
    Brotli,
    Xz,
    Lzma,
    Lzip,
    Bzip2,
    Bzip3,
    Snappy,
}

impl Codec {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "store" | "none" | "raw" => Some(Self::Store),
            "gz" | "gzip" => Some(Self::Gzip),
            "deflate" => Some(Self::Deflate),
            "zlib" => Some(Self::Zlib),
            "zst" | "zstd" => Some(Self::Zstd),
            "lz4" => Some(Self::Lz4),
            "br" | "brotli" => Some(Self::Brotli),
            "xz" | "lzma2" => Some(Self::Xz),
            "lzma" => Some(Self::Lzma),
            "lz" | "lzip" => Some(Self::Lzip),
            "bz2" | "bzip2" => Some(Self::Bzip2),
            "bz3" | "bzip3" => Some(Self::Bzip3),
            "sz" | "snappy" => Some(Self::Snappy),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Zlib => "zlib",
            Self::Zstd => "zstd",
            Self::Lz4 => "lz4",
            Self::Brotli => "brotli",
            Self::Xz => "xz",
            Self::Lzma => "lzma",
            Self::Lzip => "lzip",
            Self::Bzip2 => "bzip2",
            Self::Bzip3 => "bzip3",
            Self::Snappy => "snappy",
        }
    }

    pub const fn sqsh_id(self) -> u8 {
        match self {
            Self::Store => 0,
            Self::Zstd => 1,
            Self::Lz4 => 2,
            Self::Brotli => 3,
            Self::Gzip => 4,
            Self::Deflate => 5,
            Self::Zlib => 6,
            Self::Xz => 7,
            Self::Bzip2 => 8,
            Self::Lzma => 9,
            Self::Lzip => 10,
            Self::Bzip3 => 11,
            Self::Snappy => 12,
        }
    }

    pub const fn from_sqsh_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::Store),
            1 => Some(Self::Zstd),
            2 => Some(Self::Lz4),
            3 => Some(Self::Brotli),
            4 => Some(Self::Gzip),
            5 => Some(Self::Deflate),
            6 => Some(Self::Zlib),
            7 => Some(Self::Xz),
            8 => Some(Self::Bzip2),
            9 => Some(Self::Lzma),
            10 => Some(Self::Lzip),
            11 => Some(Self::Bzip3),
            12 => Some(Self::Snappy),
            _ => None,
        }
    }
}

/// Top-level container or single-stream archive format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "full", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "full", serde(rename_all = "snake_case"))]
pub enum ArchiveFormat {
    Sqsh,
    Zip,
    SevenZ,
    Rar,
    Tar,
    TarGzip,
    TarZstd,
    TarLz4,
    TarXz,
    TarLzma,
    TarLzip,
    TarBzip2,
    TarBzip3,
    TarBrotli,
    TarSnappy,
    Stream(Codec),
}

impl ArchiveFormat {
    pub fn parse_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().trim_start_matches('.') {
            "sqsh" => Some(Self::Sqsh),
            "zip" | "cbz" | "epub" | "jar" | "apk" | "docx" | "xlsx" | "pptx" => Some(Self::Zip),
            "7z" | "cb7" => Some(Self::SevenZ),
            "rar" | "cbr" => Some(Self::Rar),
            "tar" => Some(Self::Tar),
            "tar.gz" | "tgz" => Some(Self::TarGzip),
            "tar.zst" | "tar.zstd" | "tzst" => Some(Self::TarZstd),
            "tar.lz4" | "tlz4" => Some(Self::TarLz4),
            "tar.xz" | "txz" => Some(Self::TarXz),
            "tar.lzma" | "tlz" => Some(Self::TarLzma),
            "tar.lz" => Some(Self::TarLzip),
            "tar.bz2" | "tbz2" | "tbz" => Some(Self::TarBzip2),
            "tar.bz3" | "tbz3" => Some(Self::TarBzip3),
            "tar.br" | "tbr" => Some(Self::TarBrotli),
            "tar.sz" | "tsz" => Some(Self::TarSnappy),
            "gz" | "gzip" => Some(Self::Stream(Codec::Gzip)),
            "zst" | "zstd" => Some(Self::Stream(Codec::Zstd)),
            "lz4" => Some(Self::Stream(Codec::Lz4)),
            "br" | "brotli" => Some(Self::Stream(Codec::Brotli)),
            "xz" => Some(Self::Stream(Codec::Xz)),
            "lzma" => Some(Self::Stream(Codec::Lzma)),
            "lz" | "lzip" => Some(Self::Stream(Codec::Lzip)),
            "bz2" | "bzip2" => Some(Self::Stream(Codec::Bzip2)),
            "bz3" | "bzip3" => Some(Self::Stream(Codec::Bzip3)),
            "sz" | "snappy" => Some(Self::Stream(Codec::Snappy)),
            "deflate" => Some(Self::Stream(Codec::Deflate)),
            "zlib" => Some(Self::Stream(Codec::Zlib)),
            _ => None,
        }
    }

    pub fn from_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
        let compound = [
            (".tar.gz", Self::TarGzip),
            (".tgz", Self::TarGzip),
            (".tar.zst", Self::TarZstd),
            (".tar.zstd", Self::TarZstd),
            (".tzst", Self::TarZstd),
            (".tar.lz4", Self::TarLz4),
            (".tlz4", Self::TarLz4),
            (".tar.xz", Self::TarXz),
            (".txz", Self::TarXz),
            (".tar.lzma", Self::TarLzma),
            (".tlz", Self::TarLzma),
            (".tar.lz", Self::TarLzip),
            (".tar.bz2", Self::TarBzip2),
            (".tbz2", Self::TarBzip2),
            (".tar.bz3", Self::TarBzip3),
            (".tbz3", Self::TarBzip3),
            (".tar.br", Self::TarBrotli),
            (".tar.sz", Self::TarSnappy),
            (".tsz", Self::TarSnappy),
            (".sqsh", Self::Sqsh),
            (".zip", Self::Zip),
            (".7z", Self::SevenZ),
            (".rar", Self::Rar),
            (".cbr", Self::Rar),
            (".tar", Self::Tar),
            (".gz", Self::Stream(Codec::Gzip)),
            (".zst", Self::Stream(Codec::Zstd)),
            (".zstd", Self::Stream(Codec::Zstd)),
            (".lz4", Self::Stream(Codec::Lz4)),
            (".br", Self::Stream(Codec::Brotli)),
            (".xz", Self::Stream(Codec::Xz)),
            (".lzma", Self::Stream(Codec::Lzma)),
            (".lz", Self::Stream(Codec::Lzip)),
            (".bz2", Self::Stream(Codec::Bzip2)),
            (".bz3", Self::Stream(Codec::Bzip3)),
            (".sz", Self::Stream(Codec::Snappy)),
        ];
        for (suffix, fmt) in compound {
            if name.ends_with(suffix) {
                return Some(fmt);
            }
        }
        None
    }

    /// Sniffs format from the leading bytes of a file or stream (at least 512 bytes ideal for TAR).
    pub fn sniff_magic(head: &[u8]) -> Option<Self> {
        if head.is_empty() {
            return None;
        }
        // 1. O(1) leading-byte jump table for standard magic signatures.
        match head[0] {
            b'S' if head.len() >= 8 && &head[0..8] == b"SQWSH001" => return Some(Self::Sqsh),
            b'7' if head.len() >= 6 && &head[0..6] == b"7z\xbc\xaf\x27\x1c" => {
                return Some(Self::SevenZ);
            }
            b'R' if (head.len() >= 7 && &head[0..7] == b"Rar!\x1a\x07\x00")
                || (head.len() >= 8 && &head[0..8] == b"Rar!\x1a\x07\x01\x00") =>
            {
                return Some(Self::Rar);
            }
            b'P' if head.len() >= 4
                && (&head[0..4] == b"PK\x03\x04"
                    || &head[0..4] == b"PK\x05\x06"
                    || &head[0..4] == b"PK\x07\x08") =>
            {
                return Some(Self::Zip);
            }
            0xfd if head.len() >= 6 && &head[0..6] == b"\xfd7zXZ\x00" => {
                return Some(Self::Stream(Codec::Xz));
            }
            b'L' if head.len() >= 4 && &head[0..4] == b"LZIP" => {
                return Some(Self::Stream(Codec::Lzip));
            }
            b'B' if head.len() >= 5 && &head[0..5] == b"BZ3v1" => {
                return Some(Self::Stream(Codec::Bzip3));
            }
            b'B' if head.len() >= 3 && &head[0..3] == b"BZh" => {
                return Some(Self::Stream(Codec::Bzip2));
            }
            0xff if head.len() >= 10 && &head[0..10] == b"\xff\x06\x00\x00sNaPpY" => {
                return Some(Self::Stream(Codec::Snappy));
            }
            0x28 if head.len() >= 4 && head[0..4] == [0x28, 0xB5, 0x2F, 0xFD] => {
                return Some(Self::Stream(Codec::Zstd));
            }
            0x04 if head.len() >= 4 && head[0..4] == [0x04, 0x22, 0x4D, 0x18] => {
                return Some(Self::Stream(Codec::Lz4));
            }
            0x1F if head.len() >= 2 && head[1] == 0x8B => {
                return Some(Self::Stream(Codec::Gzip));
            }
            _ => {}
        }
        // 2. POSIX ustar TAR magic at offset 257.
        if head.len() >= 263 && &head[257..262] == b"ustar" {
            return Some(Self::Tar);
        }
        // 3. SIMD ZIP polyglot scan (e.g. JPEG/ELF prepended before local file header).
        if head.len() > 4 && dinkydb_hw::find_subslice(head, b"PK\x03\x04").is_some() {
            return Some(Self::Zip);
        }
        None
    }

    pub fn is_archive(self) -> bool {
        !matches!(self, Self::Stream(_))
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Sqsh => "sqsh",
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::Rar => "rar",
            Self::Tar => "tar",
            Self::TarGzip => "tar.gz",
            Self::TarZstd => "tar.zst",
            Self::TarLz4 => "tar.lz4",
            Self::TarXz => "tar.xz",
            Self::TarLzma => "tar.lzma",
            Self::TarLzip => "tar.lz",
            Self::TarBzip2 => "tar.bz2",
            Self::TarBzip3 => "tar.bz3",
            Self::TarBrotli => "tar.br",
            Self::TarSnappy => "tar.sz",
            Self::Stream(c) => c.as_str(),
        }
    }
}

/// Strips the outermost recognized compression/archive suffix from a filename for default unpack output.
pub fn strip_extension(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());
    let lower = name.to_ascii_lowercase();
    for suffix in [
        ".tar.gz",
        ".tar.zst",
        ".tar.zstd",
        ".tar.lz4",
        ".tar.xz",
        ".tar.lzma",
        ".tar.lz",
        ".tar.bz2",
        ".tar.bz3",
        ".tar.br",
        ".tar.sz",
        ".tgz",
        ".tzst",
        ".tlz4",
        ".txz",
        ".tlz",
        ".tbz2",
        ".tbz3",
        ".tsz",
        ".sqsh",
        ".zip",
        ".7z",
        ".rar",
        ".cbr",
        ".tar",
        ".gz",
        ".zst",
        ".zstd",
        ".lz4",
        ".br",
        ".xz",
        ".lzma",
        ".lz",
        ".bz2",
        ".bz3",
        ".sz",
    ] {
        if lower.ends_with(suffix) && name.len() > suffix.len() {
            return name[..name.len() - suffix.len()].to_string();
        }
    }
    format!("{name}.out")
}
