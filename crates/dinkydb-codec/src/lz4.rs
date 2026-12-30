//! Lean, `#![forbid(unsafe_code)]`, bomb-capped LZ4 block compression exposed directly
//! under `--no-default-features --features lz4` (no `full` feature required).

use std::fmt;

/// Errors returned by bomb-capped LZ4 block decompression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lz4Error {
    TruncatedHeader,
    BombExceeded { declared: usize, max: usize },
    DecodeFailed(String),
}

impl fmt::Display for Lz4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => {
                write!(f, "LZ4 block missing 4-byte uncompressed length header")
            }
            Self::BombExceeded { declared, max } => {
                write!(f, "LZ4 declared size {declared} exceeds limit {max}")
            }
            Self::DecodeFailed(msg) => write!(f, "LZ4 block decode failed: {msg}"),
        }
    }
}

impl std::error::Error for Lz4Error {}

/// Compresses `input` into a size-prefixed LZ4 block (`[u32 LE uncompressed_len][lz4_block]`).
pub fn compress_block(input: &[u8]) -> Vec<u8> {
    lz4_flex::block::compress_prepend_size(input)
}

/// Compresses `input` into a caller-owned buffer (`[u32 LE uncompressed_len][lz4_block]`),
/// reusing existing `out` capacity to avoid per-block heap allocation.
pub fn compress_block_into(input: &[u8], out: &mut Vec<u8>) {
    let max_comp = lz4_flex::block::get_maximum_output_size(input.len());
    out.clear();
    out.resize(4 + max_comp, 0);
    out[..4].copy_from_slice(&(input.len() as u32).to_le_bytes());
    let written = lz4_flex::block::compress_into(input, &mut out[4..]).unwrap_or(0);
    out.truncate(4 + written);
}

/// Decompresses a size-prefixed LZ4 block, rejecting declared outputs exceeding `max_uncompressed_bytes`
/// **before** allocating the output buffer.
pub fn decompress_block(input: &[u8], max_uncompressed_bytes: usize) -> Result<Vec<u8>, Lz4Error> {
    if input.len() < 4 {
        return Err(Lz4Error::TruncatedHeader);
    }
    let declared = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    if declared > max_uncompressed_bytes {
        return Err(Lz4Error::BombExceeded {
            declared,
            max: max_uncompressed_bytes,
        });
    }
    lz4_flex::block::decompress(&input[4..], declared)
        .map_err(|e| Lz4Error::DecodeFailed(e.to_string()))
}

/// Decompresses a size-prefixed LZ4 block directly into a reusable caller buffer `out`,
/// enforcing `max_uncompressed_bytes` before resizing.
pub fn decompress_block_into(
    input: &[u8],
    max_uncompressed_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<(), Lz4Error> {
    if input.len() < 4 {
        return Err(Lz4Error::TruncatedHeader);
    }
    let declared = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    if declared > max_uncompressed_bytes {
        return Err(Lz4Error::BombExceeded {
            declared,
            max: max_uncompressed_bytes,
        });
    }
    out.resize(declared, 0);
    let written = lz4_flex::block::decompress_into(&input[4..], out)
        .map_err(|e| Lz4Error::DecodeFailed(e.to_string()))?;
    out.truncate(written);
    Ok(())
}

/// Compresses `input` into a raw LZ4 block without a length prefix.
pub fn compress_raw(input: &[u8]) -> Vec<u8> {
    lz4_flex::block::compress(input)
}

/// Compresses `input` into a caller-owned raw LZ4 block buffer without a length prefix.
pub fn compress_raw_into(input: &[u8], out: &mut Vec<u8>) {
    let max_comp = lz4_flex::block::get_maximum_output_size(input.len());
    out.clear();
    out.resize(max_comp, 0);
    let written = lz4_flex::block::compress_into(input, out).unwrap_or(0);
    out.truncate(written);
}

/// Decompresses a raw LZ4 block of known `uncompressed_len`, enforcing `max_uncompressed_bytes`.
pub fn decompress_raw(
    input: &[u8],
    uncompressed_len: usize,
    max_uncompressed_bytes: usize,
) -> Result<Vec<u8>, Lz4Error> {
    if uncompressed_len > max_uncompressed_bytes {
        return Err(Lz4Error::BombExceeded {
            declared: uncompressed_len,
            max: max_uncompressed_bytes,
        });
    }
    lz4_flex::block::decompress(input, uncompressed_len)
        .map_err(|e| Lz4Error::DecodeFailed(e.to_string()))
}

/// Decompresses a raw LZ4 block into a reusable caller buffer `out`, enforcing `max_uncompressed_bytes`.
pub fn decompress_raw_into(
    input: &[u8],
    uncompressed_len: usize,
    max_uncompressed_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<(), Lz4Error> {
    if uncompressed_len > max_uncompressed_bytes {
        return Err(Lz4Error::BombExceeded {
            declared: uncompressed_len,
            max: max_uncompressed_bytes,
        });
    }
    out.resize(uncompressed_len, 0);
    let written = lz4_flex::block::decompress_into(input, out)
        .map_err(|e| Lz4Error::DecodeFailed(e.to_string()))?;
    out.truncate(written);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_block_roundtrip_and_bomb_guard() {
        let src = b"sqwsh-lz4-test-pattern-".repeat(256);
        let packed = compress_block(&src);
        assert!(packed.len() < src.len() / 5);
        assert_eq!(decompress_block(&packed, src.len()).unwrap(), src);

        let err = decompress_block(&packed, 64).unwrap_err();
        assert!(matches!(err, Lz4Error::BombExceeded { .. }));
    }
}
