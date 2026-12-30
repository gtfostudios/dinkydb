//! Fast 8 KiB compressibility estimator & incompressible-media short-circuit.
//!
//! Runs in <30 us on an 8 KiB sample by combining:
//! 1. Known already-compressed binary magic headers (JPEG, WebP, MP4, MP3, Opus, Zstd, Gzip, XZ, 7z, WOFF2, etc.).
//! 2. Order-1 byte-prediction hit rate + byte-histogram deviation estimator.
//!
//! Files/chunks scoring below `INCOMPRESSIBLE_THRESHOLD` are automatically stored uncompressed
//! instead of wasting CPU cycles attempting to re-compress high-entropy bytes.

/// Default compressibility threshold below which auto-store skips compression.
pub const INCOMPRESSIBLE_THRESHOLD: f32 = 0.08;

/// Sample window examined for compressibility classification (8 KiB).
pub const SAMPLE_BYTES: usize = 8_192;

/// Checks if the leading bytes match an already-compressed media or archive container.
pub fn has_incompressible_magic(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    // JPEG
    if head[0..3] == [0xFF, 0xD8, 0xFF] {
        return true;
    }
    // PNG (already DEFLATE-compressed IDAT)
    if head.len() >= 8 && head[0..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return true;
    }
    // RIFF WEBP / AVI
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return true;
    }
    // ISO BMFF (MP4 / M4A / HEIC / AVIF / MOV)
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        return true;
    }
    // Matroska / WebM
    if head[0..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return true;
    }
    // MP3 / ID3 / Ogg / FLAC
    if &head[0..3] == b"ID3" || &head[0..4] == b"OggS" || &head[0..4] == b"fLaC" {
        return true;
    }
    // WOFF2
    if &head[0..4] == b"wOF2" {
        return true;
    }
    // Already-compressed archives & streams
    if head[0..2] == [0x1F, 0x8B]
        || head[0..4] == [0x28, 0xB5, 0x2F, 0xFD]
        || head[0..4] == [0x04, 0x22, 0x4D, 0x18]
        || (head.len() >= 6 && &head[0..6] == b"\xfd7zXZ\x00")
        || (head.len() >= 6 && &head[0..6] == b"7z\xbc\xaf\x27\x1c")
        || &head[0..3] == b"BZh"
        || (head.len() >= 5 && &head[0..5] == b"BZ3v1")
        || &head[0..4] == b"LZIP"
        || (head.len() >= 7 && &head[0..7] == b"Rar!\x1a\x07\x00")
        || (head.len() >= 8 && &head[0..8] == b"Rar!\x1a\x07\x01\x00")
        || &head[0..4] == b"PK\x03\x04"
        || (head.len() >= 8 && &head[0..8] == b"SQWSH001")
    {
        return true;
    }
    false
}

/// Estimates compressibility in `[0.0, 1.0]` using order-1 byte prediction + histogram stddev.
///
/// Values near `0.0` are random/encrypted/already-compressed; `> 0.10` are compressible;
/// `> 0.45` are highly compressible text/SQL/JSON/code.
pub fn estimate_compressibility(data: &[u8]) -> f32 {
    let sample = &data[..data.len().min(SAMPLE_BYTES)];
    if sample.len() < 64 {
        return 1.0; // Tiny inputs: defer to codec decision
    }
    if has_incompressible_magic(sample) {
        return 0.0;
    }

    // Single-pass 512 B L1d-resident `[u16; 256]` histogram + branchless order-1 predictor,
    // followed by exact integer sum-of-squares (auto-vectorizes to AVX2 `vpmaddwd`/NEON `vmlal`).
    let mut counts = [0u16; 256];
    let mut last_after = [0u8; 256];
    let mut prev = sample[0];
    counts[prev as usize] = 1;
    let mut hits = 0u32;

    for &b in &sample[1..] {
        counts[b as usize] += 1;
        hits += u32::from(last_after[prev as usize] == b);
        last_after[prev as usize] = b;
        prev = b;
    }

    let mut sum_sq = 0u32;
    for &c in &counts {
        let cu = u32::from(c);
        sum_sq = sum_sq.wrapping_add(cu * cu);
    }

    let n = sample.len() as f32;
    let pred_rate = (hits as f32) / (n - 1.0);
    let pred_score = pred_rate.powf(0.6);

    // Byte histogram L2 deviation above uniform white noise: sum((c_i - n/256)^2) = sum(c_i^2) - n^2/256
    let nf = sample.len() as f64;
    let var_sum = ((sum_sq as f64) - (nf * nf) / 256.0).max(0.0) as f32;
    let stddev = (var_sum / 256.0).sqrt();
    let expected_noise = (n / 256.0).sqrt();
    let norm_dev = ((stddev - expected_noise).max(0.0) / (n * 0.0625)).clamp(0.0, 1.0);
    let hist_score = norm_dev.powf(0.4);

    ((pred_score + hist_score) * 0.5).powf(0.9).clamp(0.0, 1.0)
}

/// Returns `true` when the payload is likely already compressed or random and should be stored raw.
pub fn should_store_raw(data: &[u8]) -> bool {
    if data.len() < 256 {
        return false;
    }
    estimate_compressibility(data) < INCOMPRESSIBLE_THRESHOLD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_compressible_and_random_is_stored() {
        let sql = b"INSERT INTO events VALUES (1,'radio','ok','{\"a\":1}');\n".repeat(120);
        assert!(!should_store_raw(&sql));
        assert!(estimate_compressibility(&sql) > 0.35);

        // Deterministic xorshift64 pseudo-random incompressible block
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = vec![0u8; 8192];
        for b in &mut rnd {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xff) as u8;
        }
        assert!(should_store_raw(&rnd));

        let mut fake_jpg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        fake_jpg.extend_from_slice(&[0u8; 1024]);
        assert!(should_store_raw(&fake_jpg));
    }
}
