//! Auto-vectorized 4-lane `f32` vector similarity & distance primitives (`#![forbid(unsafe_code)]`)
//! for RAG, embeddings, audio features, and semantic ranking (auto-vectorizes to NEON / AVX2).

/// 4-lane unrolled inner product `sum(a[i] * b[i])`.
#[inline]
pub fn dot_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut s0 = 0.0f32;
    let mut s1 = 0.0f32;
    let mut s2 = 0.0f32;
    let mut s3 = 0.0f32;
    let chunks = n / 4;
    for c in 0..chunks {
        let base = c * 4;
        s0 += a[base] * b[base];
        s1 += a[base + 1] * b[base + 1];
        s2 += a[base + 2] * b[base + 2];
        s3 += a[base + 3] * b[base + 3];
    }
    let mut total = (s0 + s1) + (s2 + s3);
    for i in (chunks * 4)..n {
        total += a[i] * b[i];
    }
    total
}

/// 4-lane unrolled squared Euclidean distance `sum((a[i] - b[i])^2)`.
#[inline]
pub fn l2_squared_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut s0 = 0.0f32;
    let mut s1 = 0.0f32;
    let mut s2 = 0.0f32;
    let mut s3 = 0.0f32;
    let chunks = n / 4;
    for c in 0..chunks {
        let base = c * 4;
        let d0 = a[base] - b[base];
        let d1 = a[base + 1] - b[base + 1];
        let d2 = a[base + 2] - b[base + 2];
        let d3 = a[base + 3] - b[base + 3];
        s0 += d0 * d0;
        s1 += d1 * d1;
        s2 += d2 * d2;
        s3 += d3 * d3;
    }
    let mut total = (s0 + s1) + (s2 + s3);
    for i in (chunks * 4)..n {
        let d = a[i] - b[i];
        total += d * d;
    }
    total
}

/// Euclidean (L2) distance between two `f32` vectors.
#[inline]
pub fn l2_distance_f32(a: &[f32], b: &[f32]) -> f32 {
    l2_squared_f32(a, b).sqrt()
}

/// 4-lane unrolled cosine similarity in `[-1.0, 1.0]` (returns `0.0` if either norm is zero).
#[inline]
pub fn cosine_similarity_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (mut d0, mut d1, mut d2, mut d3) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    let (mut na0, mut na1, mut na2, mut na3) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    let (mut nb0, mut nb1, mut nb2, mut nb3) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    let chunks = n / 4;
    for c in 0..chunks {
        let base = c * 4;
        let (x0, x1, x2, x3) = (a[base], a[base + 1], a[base + 2], a[base + 3]);
        let (y0, y1, y2, y3) = (b[base], b[base + 1], b[base + 2], b[base + 3]);
        d0 += x0 * y0;
        d1 += x1 * y1;
        d2 += x2 * y2;
        d3 += x3 * y3;
        na0 += x0 * x0;
        na1 += x1 * x1;
        na2 += x2 * x2;
        na3 += x3 * x3;
        nb0 += y0 * y0;
        nb1 += y1 * y1;
        nb2 += y2 * y2;
        nb3 += y3 * y3;
    }
    let mut dot = (d0 + d1) + (d2 + d3);
    let mut na = (na0 + na1) + (na2 + na3);
    let mut nb = (nb0 + nb1) + (nb2 + nb3);
    for i in (chunks * 4)..n {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    let denom = (na * nb).sqrt();
    if denom == 0.0 || !denom.is_finite() {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

/// Normalizes `v` in place to unit L2 length (no-op if norm is zero).
pub fn normalize_l2_f32(v: &mut [f32]) {
    let norm = dot_f32(v, v).sqrt();
    if norm > 0.0 && norm.is_finite() {
        let inv = 1.0 / norm;
        for x in v.iter_mut() {
            *x *= inv;
        }
    }
}

/// Encodes `f32` values into packed little-endian bytes (`len * 4` bytes).
pub fn encode_f32_le(values: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 4);
    for &v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Decodes packed little-endian bytes into `Vec<f32>` (returns `None` if `bytes.len() % 4 != 0`).
pub fn decode_f32_le(bytes: &[u8]) -> Option<Vec<f32>> {
    let (chunks, rem) = bytes.as_chunks::<4>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &chunk in chunks {
        out.push(f32::from_le_bytes(chunk));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_similarity_distance_and_codec_work() {
        let a = [1.0f32, 0.0, 0.0, 0.0, 0.0];
        let b = [0.0f32, 1.0, 0.0, 0.0, 0.0];
        assert!((cosine_similarity_f32(&a, &a) - 1.0).abs() < 1e-6);
        assert!(cosine_similarity_f32(&a, &b).abs() < 1e-6);
        assert!((l2_distance_f32(&a, &b) - 2.0f32.sqrt()).abs() < 1e-6);

        let mut v = vec![3.0f32, 4.0];
        normalize_l2_f32(&mut v);
        assert!((dot_f32(&v, &v) - 1.0).abs() < 1e-6);

        let raw = encode_f32_le(&v);
        assert_eq!(decode_f32_le(&raw).unwrap(), v);
        assert!(decode_f32_le(&[1, 2, 3]).is_none());
    }
}
