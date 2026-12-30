use std::num::NonZeroU64;

use anyhow::{Context, Result};

/// Offline ultra-dense Zopfli RFC 1952 Gzip compression (3-8% smaller than `gzip -9`).
///
/// Intended strictly for build-time static asset precompression (`sqwsh precompress --zopfli`),
/// never for real-time dynamic HTTP responses.
pub fn zopfli_gzip_compress(input: &[u8], iterations: u64) -> Result<Vec<u8>> {
    let iter_count = NonZeroU64::new(iterations.clamp(1, 200)).unwrap_or(NonZeroU64::MIN);
    let opts = zopfli::Options {
        iteration_count: iter_count,
        ..Default::default()
    };
    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    zopfli::compress(opts, zopfli::Format::Gzip, input, &mut out)
        .context("zopfli gzip compression failed")?;
    Ok(out)
}

/// Offline ultra-dense Zopfli raw DEFLATE compression.
pub fn zopfli_deflate_compress(input: &[u8], iterations: u64) -> Result<Vec<u8>> {
    let iter_count = NonZeroU64::new(iterations.clamp(1, 200)).unwrap_or(NonZeroU64::MIN);
    let opts = zopfli::Options {
        iteration_count: iter_count,
        ..Default::default()
    };
    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    zopfli::compress(opts, zopfli::Format::Deflate, input, &mut out)
        .context("zopfli deflate compression failed")?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::super::decoder::{HttpDecodeLimits, HttpDecoder};
    use super::super::encoder::{HttpCompressionPreset, HttpEncoder};
    use super::super::negotiate::HttpEncoding;
    use super::*;

    #[test]
    fn zopfli_gzip_beats_or_matches_standard_gzip9_and_roundtrips() {
        let sample = b"function renderItemCard(item){return `<div class='card'>${item.title}: ${item.summary}</div>`;}\n".repeat(120);
        let zop = zopfli_gzip_compress(&sample, 10).unwrap();

        let mut std_enc =
            HttpEncoder::new(HttpEncoding::Gzip, HttpCompressionPreset::WebStatic).unwrap();
        let mut std_gz = BytesMut::new();
        std_enc.push_chunk(&sample, &mut std_gz).unwrap();
        std_enc.finish(&mut std_gz).unwrap();

        assert!(
            zop.len() <= std_gz.len(),
            "expected zopfli ({}) <= gzip -9 ({})",
            zop.len(),
            std_gz.len()
        );

        let mut dec = HttpDecoder::new(HttpEncoding::Gzip, HttpDecodeLimits::default()).unwrap();
        let mut restored = BytesMut::new();
        dec.push_chunk(&zop, &mut restored).unwrap();
        dec.finish(&mut restored).unwrap();
        assert_eq!(&restored[..], &sample[..]);
    }
}
