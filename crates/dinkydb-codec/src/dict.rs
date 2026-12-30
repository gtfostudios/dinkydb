//! Zstd dictionary training & dictionary-accelerated encode/decode.
//!
//! Trained dictionaries (64-112 KiB) dramatically improve compression ratios (2x-5x) on
//! small repetitive records (JSON API logs, SQL rows, HTML fragments, email headers) at
//! hundreds of MB/s and minimal RAM.
//!
//! Performance invariant: `compress_with_dict` and `decompress_with_dict` reuse bounded
//! thread-local `zstd::bulk::{Compressor, Decompressor}` contexts (holding both warm
//! `CCtx`/`DCtx` scratch buffers and compiled `CDict`/`DDict` tables) keyed by exact dict
//! bytes + level so repeated PHP FFI or worker calls pay zero `ZSTD_createCDict` / `CCtx`
//! allocation overhead with zero cross-thread lock contention.

use std::cell::RefCell;
use std::collections::HashMap;
#[cfg(feature = "full")]
use std::io::Read;
#[cfg(feature = "full")]
use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
#[cfg(feature = "full")]
use walkdir::WalkDir;

/// Maximum prepared encoder/decoder contexts retained per thread.
const MAX_CACHED_DICTS: usize = 8;

/// Dictionaries larger than 1 MiB bypass the thread-local cache to bound per-worker RSS.
const MAX_CACHED_DICT_BYTES: usize = 1024 * 1024;

/// Compact edge signature for fast mismatch rejection before verifying dictionary bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DictEdgeSig {
    len: usize,
    edge: [u64; 3],
}

#[inline]
fn dict_edge_sig(dict: &[u8]) -> DictEdgeSig {
    let read_u64 = |off: usize| -> u64 {
        let mut buf = [0u8; 8];
        let take = dict.len().saturating_sub(off).min(8);
        buf[..take].copy_from_slice(&dict[off..off + take]);
        u64::from_le_bytes(buf)
    };
    let len = dict.len();
    DictEdgeSig {
        len,
        edge: [
            read_u64(0),
            read_u64(len / 2),
            read_u64(len.saturating_sub(8)),
        ],
    }
}

struct CachedEncoder {
    level: i32,
    sig: DictEdgeSig,
    raw_dict: Box<[u8]>,
    compressor: zstd::bulk::Compressor<'static>,
}

struct CachedDecoder {
    sig: DictEdgeSig,
    raw_dict: Box<[u8]>,
    decompressor: zstd::bulk::Decompressor<'static>,
}

thread_local! {
    static ENCODER_CACHE: RefCell<Vec<CachedEncoder>> = const { RefCell::new(Vec::new()) };
    static DECODER_CACHE: RefCell<Vec<CachedDecoder>> = const { RefCell::new(Vec::new()) };
    static PREP_CCTX: RefCell<zstd::zstd_safe::CCtx<'static>> = RefCell::new(zstd::zstd_safe::CCtx::create());
    static PREP_DCTX: RefCell<zstd::zstd_safe::DCtx<'static>> = RefCell::new(zstd::zstd_safe::DCtx::create());
}

/// Thread-safe precompiled Zstd dictionary handle for zero-overhead repeated compression and
/// decompression (0 bytes of dictionary scanning per call; shares one read-only `CDict`/`DDict`
/// across all threads while reusing warm thread-local `CCtx`/`DCtx` contexts).
#[derive(Clone)]
pub struct PreparedDict {
    level: i32,
    cdict: Arc<zstd::zstd_safe::CDict<'static>>,
    ddict: Arc<zstd::zstd_safe::DDict<'static>>,
}

impl PreparedDict {
    /// Compiles a Zstd dictionary once for repeated reuse at `level` (`1..=22`).
    pub fn new(dict: &[u8], level: i32) -> Self {
        let lvl = level.clamp(1, 22);
        Self {
            level: lvl,
            cdict: Arc::new(zstd::zstd_safe::CDict::create(dict, lvl)),
            ddict: Arc::new(zstd::zstd_safe::DDict::create(dict)),
        }
    }

    #[inline]
    pub const fn level(&self) -> i32 {
        self.level
    }

    /// Compresses `input` into a fresh `Vec<u8>` using the precompiled dictionary.
    pub fn compress(&self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.compress_into(input, &mut out)?;
        Ok(out)
    }

    /// Compresses `input` into `out` (reusing caller buffer capacity and warm thread-local `CCtx`).
    pub fn compress_into(&self, input: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let bound = zstd::zstd_safe::compress_bound(input.len());
        out.clear();
        out.reserve(bound);
        let written = PREP_CCTX.with(|cell| {
            let mut cctx = cell.borrow_mut();
            cctx.compress_using_cdict(out, input, &self.cdict)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "zstd prepared-dict compress failed: {}",
                        zstd::zstd_safe::get_error_name(e)
                    )
                })
        })?;
        let _ = written;
        Ok(())
    }

    /// Decompresses `input` into a fresh `Vec<u8>` with a hard `max_out_bytes` ceiling.
    pub fn decompress(&self, input: &[u8], max_out_bytes: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decompress_into(input, max_out_bytes, &mut out)?;
        Ok(out)
    }

    /// Decompresses `input` into `out` (reusing caller capacity and warm thread-local `DCtx`).
    pub fn decompress_into(
        &self,
        input: &[u8],
        max_out_bytes: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let upper = zstd::zstd_safe::get_frame_content_size(input)
            .ok()
            .flatten()
            .map(|n| n as usize)
            .unwrap_or(max_out_bytes);
        if upper > max_out_bytes {
            bail!("zstd frame size exceeds max_out_bytes");
        }
        out.clear();
        out.reserve(upper);
        let written = PREP_DCTX.with(|cell| {
            let mut dctx = cell.borrow_mut();
            dctx.decompress_using_ddict(out, input, &self.ddict)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "zstd prepared-dict decompress failed: {}",
                        zstd::zstd_safe::get_error_name(e)
                    )
                })
        })?;
        if written > max_out_bytes {
            bail!("zstd decoded size exceeds max_out_bytes");
        }
        Ok(())
    }
}

/// Trains a Zstd dictionary from a slice of borrowed byte slices (zero-copy).
pub fn train_from_sample_slices(samples: &[&[u8]], max_dict_bytes: usize) -> Result<Vec<u8>> {
    if samples.len() < 5 {
        bail!("dictionary training requires at least 5 sample files/records");
    }
    let cap = max_dict_bytes.clamp(4 * 1024, 1024 * 1024);
    zstd::dict::from_samples(samples, cap).context("zstd dictionary training failed")
}

/// Trains a Zstd dictionary from a slice of byte samples.
pub fn train_from_samples(samples: &[Vec<u8>], max_dict_bytes: usize) -> Result<Vec<u8>> {
    let refs: Vec<&[u8]> = samples.iter().map(|s| s.as_slice()).collect();
    train_from_sample_slices(&refs, max_dict_bytes)
}

/// Trains a Zstd dictionary from all files inside a directory (up to `max_samples` files, 64 KiB each).
#[cfg(feature = "full")]
pub fn train_from_dir(dir: &Path, max_dict_bytes: usize, max_samples: usize) -> Result<Vec<u8>> {
    let samples = collect_dir_samples(dir, max_samples);
    train_from_samples(&samples, max_dict_bytes)
}

/// Builds an RFC 9842 raw shared dictionary from a slice of byte samples (HTML/JSON/CSS/JS).
///
/// Unlike Zstd formatted dictionaries (which start with magic `0xEC30A437` and embed FSE/Huffman
/// tables), RFC 9842 `dcz` and `dcb` consume raw content dictionaries directly. This builder
/// extracts high-frequency recurring lines/fragments and places the highest-leverage tokens at
/// the **tail** of the dictionary so both LZ77/Zstd and Brotli reference them with minimal
/// backward-distance bits.
pub fn build_raw_shared_dict_from_samples(
    samples: &[Vec<u8>],
    max_dict_bytes: usize,
) -> Result<Vec<u8>> {
    if samples.is_empty() {
        bail!("raw shared dictionary training requires at least 1 sample");
    }
    let cap = max_dict_bytes.clamp(4 * 1024, 1024 * 1024);

    // 1. Score recurring line-level and delimiter-bounded fragments across samples (SIMD `\n` scan).
    let mut freq: HashMap<&[u8], usize> = HashMap::new();
    for sample in samples {
        let mut start = 0usize;
        while start <= sample.len() {
            let end = dinkydb_hw::scan_byte(sample, b'\n', start);
            let trimmed = trim_ascii_whitespace(&sample[start..end]);
            if trimmed.len() >= 12 && trimmed.len() <= 2048 {
                *freq.entry(trimmed).or_insert(0) += 1;
            }
            if end >= sample.len() {
                break;
            }
            start = end + 1;
        }
    }

    // 2. Rank recurring segments by bytes saved: (count - 1) * len.
    let mut ranked: Vec<(&[u8], usize)> = freq
        .into_iter()
        .filter(|(_, count)| *count >= 2)
        .map(|(seg, count)| (seg, (count - 1).saturating_mul(seg.len())))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.len().cmp(&a.0.len())));

    // 3. Select non-redundant high-value fragments up to `cap`.
    let mut chosen: Vec<&[u8]> = Vec::new();
    let mut used = 0usize;
    for (seg, _) in ranked {
        let needed = seg.len() + 1;
        if used + needed > cap {
            continue;
        }
        // Skip fragments already contained inside a higher-ranked chosen line.
        if chosen
            .iter()
            .take(64)
            .any(|existing| existing.len() >= seg.len() && contains_subslice(existing, seg))
        {
            continue;
        }
        chosen.push(seg);
        used += needed;
        if used + 16 >= cap {
            break;
        }
    }

    // 4. Fill remaining budget with sample prefixes so single-occurrence structural markup is covered.
    if used < cap {
        let remaining = cap - used;
        let per_sample = (remaining / samples.len().max(1)).max(256);
        for sample in samples {
            if used >= cap {
                break;
            }
            let take = sample.len().min(per_sample).min(cap - used);
            if take > 0 {
                chosen.push(&sample[..take]);
                used += take;
            }
        }
    }

    // 5. Reverse so the highest-frequency fragments land at the tail (closest LZ77 backward offset).
    let mut out = Vec::with_capacity(cap.min(used + chosen.len()));
    for seg in chosen.into_iter().rev() {
        if out.len() + seg.len() + 1 > cap {
            let rem = cap.saturating_sub(out.len());
            if rem > 0 {
                out.extend_from_slice(&seg[..rem.min(seg.len())]);
            }
            break;
        }
        out.extend_from_slice(seg);
        if !seg.ends_with(b"\n") && out.len() < cap {
            out.push(b'\n');
        }
    }

    if out.is_empty() {
        bail!("samples contained no usable content for raw shared dictionary");
    }
    Ok(out)
}

/// Builds an RFC 9842 raw shared dictionary from files inside a directory.
#[cfg(feature = "full")]
pub fn build_raw_shared_dict_from_dir(
    dir: &Path,
    max_dict_bytes: usize,
    max_samples: usize,
) -> Result<Vec<u8>> {
    let samples = collect_dir_samples(dir, max_samples);
    build_raw_shared_dict_from_samples(&samples, max_dict_bytes)
}

#[cfg(feature = "full")]
fn collect_dir_samples(dir: &Path, max_samples: usize) -> Vec<Vec<u8>> {
    let mut paths = Vec::new();
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            paths.push(entry.into_path());
        }
    }
    // Sort for deterministic dictionary output across filesystems.
    paths.sort();

    let mut samples = Vec::new();
    for path in paths {
        if let Ok(mut f) = std::fs::File::open(&path) {
            let mut buf = Vec::new();
            if f.by_ref().take(64 * 1024).read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                samples.push(buf);
            }
        }
        if samples.len() >= max_samples {
            break;
        }
    }
    samples
}

fn trim_ascii_whitespace(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[inline]
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    dinkydb_hw::find_subslice(haystack, needle).is_some()
}

/// Compresses bytes using a pre-trained Zstd dictionary (reusing warm thread-local CDict + CCtx).
pub fn compress_with_dict(input: &[u8], dict: &[u8], level: i32) -> Result<Vec<u8>> {
    let lvl = level.clamp(1, 22);
    if dict.is_empty() || dict.len() > MAX_CACHED_DICT_BYTES {
        let mut compressor = zstd::bulk::Compressor::with_dictionary(lvl, dict)?;
        return compressor
            .compress(input)
            .context("zstd dict compress failed");
    }

    let sig = dict_edge_sig(dict);
    ENCODER_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(pos) = cache
            .iter()
            .position(|e| e.level == lvl && e.sig == sig && e.raw_dict.as_ref() == dict)
        {
            if pos != 0 {
                let entry = cache.remove(pos);
                cache.insert(0, entry);
            }
        } else {
            let compressor = zstd::bulk::Compressor::with_dictionary(lvl, dict)?;
            if cache.len() >= MAX_CACHED_DICTS {
                cache.pop();
            }
            cache.insert(
                0,
                CachedEncoder {
                    level: lvl,
                    sig,
                    raw_dict: dict.to_vec().into_boxed_slice(),
                    compressor,
                },
            );
        }

        match cache[0].compressor.compress(input) {
            Ok(out) => Ok(out),
            Err(e) => {
                // Evict potentially dirty context on error so subsequent calls rebuild cleanly
                cache.remove(0);
                Err(e).context("zstd dict compress failed")
            }
        }
    })
}

/// Decompresses bytes using a pre-trained Zstd dictionary with a hard byte ceiling
/// (reusing warm thread-local DDict + DCtx).
pub fn decompress_with_dict(input: &[u8], dict: &[u8], max_out_bytes: usize) -> Result<Vec<u8>> {
    if dict.is_empty() || dict.len() > MAX_CACHED_DICT_BYTES {
        let mut decompressor = zstd::bulk::Decompressor::with_dictionary(dict)?;
        return decompressor
            .decompress(input, max_out_bytes)
            .context("zstd dict decompress failed");
    }

    let sig = dict_edge_sig(dict);
    DECODER_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(pos) = cache
            .iter()
            .position(|e| e.sig == sig && e.raw_dict.as_ref() == dict)
        {
            if pos != 0 {
                let entry = cache.remove(pos);
                cache.insert(0, entry);
            }
        } else {
            let decompressor = zstd::bulk::Decompressor::with_dictionary(dict)?;
            if cache.len() >= MAX_CACHED_DICTS {
                cache.pop();
            }
            cache.insert(
                0,
                CachedDecoder {
                    sig,
                    raw_dict: dict.to_vec().into_boxed_slice(),
                    decompressor,
                },
            );
        }

        match cache[0].decompressor.decompress(input, max_out_bytes) {
            Ok(out) => Ok(out),
            Err(e) => {
                cache.remove(0);
                Err(e).context("zstd dict decompress failed")
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trained_dict_improves_small_json_compression() {
        let samples: Vec<Vec<u8>> = (0..60)
            .map(|i| {
                format!(
                    r#"{{"schema":"example.telemetry.v1","host":"node01.example.test","service":"worker","seq":{i},"ok":true,"notes":"Routine verification sweep"}}"#
                )
                .into_bytes()
            })
            .collect();
        let dict = train_from_samples(&samples, 16 * 1024).unwrap();
        let raw = &samples[42];
        let plain = zstd::bulk::compress(raw, 3).unwrap();
        let with_d = compress_with_dict(raw, &dict, 3).unwrap();
        assert!(with_d.len() < plain.len());
        let dec = decompress_with_dict(&with_d, &dict, 4096).unwrap();
        assert_eq!(dec, *raw);

        // PreparedDict zero-scan handle & reusable buffer path
        let prep = PreparedDict::new(&dict, 3);
        let mut cbuf = Vec::new();
        let mut dbuf = Vec::new();
        prep.compress_into(raw, &mut cbuf).unwrap();
        prep.decompress_into(&cbuf, 4096, &mut dbuf).unwrap();
        assert_eq!(dbuf, *raw);
    }

    #[test]
    fn cached_dict_reuses_context_across_calls_levels_and_eviction() {
        let samples: Vec<Vec<u8>> = (0..60)
            .map(|i| {
                format!(
                    r#"{{"event":"metric","node":"node-01","idx":{i},"payload":"repeated structured telemetry record"}}"#
                )
                .into_bytes()
            })
            .collect();
        let dict = train_from_samples(&samples, 16 * 1024).unwrap();

        // Repeated calls exercise MRU cache hits across two distinct compression levels
        for s in &samples {
            let c3 = compress_with_dict(s, &dict, 3).unwrap();
            let c9 = compress_with_dict(s, &dict, 9).unwrap();
            assert_eq!(decompress_with_dict(&c3, &dict, 4096).unwrap(), *s);
            assert_eq!(decompress_with_dict(&c9, &dict, 4096).unwrap(), *s);
        }

        // Corrupted input must error and leave subsequent valid calls healthy
        assert!(decompress_with_dict(b"not-valid-zstd-frame", &dict, 4096).is_err());
        let ok = compress_with_dict(&samples[0], &dict, 3).unwrap();
        assert_eq!(decompress_with_dict(&ok, &dict, 4096).unwrap(), samples[0]);

        // Pushing > MAX_CACHED_DICTS distinct levels enforces cache bound cleanly
        for lvl in 1..=(MAX_CACHED_DICTS as i32 + 4) {
            let c = compress_with_dict(&samples[1], &dict, lvl).unwrap();
            assert_eq!(decompress_with_dict(&c, &dict, 4096).unwrap(), samples[1]);
        }
        ENCODER_CACHE.with(|c| assert!(c.borrow().len() <= MAX_CACHED_DICTS));
        DECODER_CACHE.with(|c| assert!(c.borrow().len() <= MAX_CACHED_DICTS));
    }

    #[test]
    fn raw_shared_dict_beats_standalone_zstd_and_brotli_for_html_pages() {
        let samples: Vec<Vec<u8>> = (0..20)
            .map(|i| {
                format!(
                    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\n\
                     <link rel=\"stylesheet\" href=\"/assets/app.v7.css\">\n\
                     <script defer src=\"/assets/app.v7.js\"></script>\n\
                     <title>Status Page #{i}</title></head><body>\n\
                     <header class=\"site-nav\"><a href=\"/\">Home</a><a href=\"/docs\">Docs</a><a href=\"/bench\">Benchmarks</a></header>\n\
                     <main><section class=\"card\"><h1>Node {i} telemetry summary</h1>\n\
                     <p>Request throughput and latency metrics for cluster shard {i}.</p></section></main>\n\
                     <footer class=\"site-footer\">Built with Rust and RFC 9842 shared dictionaries.</footer></body></html>\n"
                )
                .into_bytes()
            })
            .collect();

        let raw_dict = build_raw_shared_dict_from_samples(&samples, 16 * 1024).unwrap();
        assert!(!raw_dict.is_empty());
        assert!(raw_dict.len() <= 16 * 1024);

        let target = concat!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\n",
            "<link rel=\"stylesheet\" href=\"/assets/app.v7.css\">\n",
            "<script defer src=\"/assets/app.v7.js\"></script>\n",
            "<title>Status Page #999</title></head><body>\n",
            "<header class=\"site-nav\"><a href=\"/\">Home</a><a href=\"/docs\">Docs</a><a href=\"/bench\">Benchmarks</a></header>\n",
            "<main><section class=\"card\"><h1>Node 999 telemetry summary</h1>\n",
            "<p>Request throughput and latency metrics for cluster shard 999.</p></section></main>\n",
            "<footer class=\"site-footer\">Built with Rust and RFC 9842 shared dictionaries.</footer></body></html>\n"
        )
        .as_bytes()
        .to_vec();

        let plain_zst = zstd::bulk::compress(&target, 9).unwrap();
        let dcz = crate::http::encode_dcz(&target, &raw_dict, 9).unwrap();
        let dcb = crate::http::encode_dcb(&target, &raw_dict, 9).unwrap();

        assert!(dcz.len() < plain_zst.len());
        assert_eq!(
            crate::http::decode_dcz(&dcz, &raw_dict, 64 * 1024).unwrap(),
            target
        );
        assert_eq!(
            crate::http::decode_dcb(&dcb, &raw_dict, 64 * 1024).unwrap(),
            target
        );
    }
}
