use std::io::Write;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use bytes::BytesMut;
use flate2::{Compress, Compression, FlushCompress};
use zstd::stream::raw::{Encoder as ZstdRawEncoder, InBuffer, Operation, OutBuffer};
use zstd::zstd_safe::CParameter;

use super::negotiate::HttpEncoding;
use super::STREAM_SCRATCH_BYTES;

/// Latency- and memory-bounded tuning presets for HTTP compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpCompressionPreset {
    /// Real-time dynamic HTTP: sub-ms latency & 256 KiB window cap (`br q=4/w18`, `gz L5`, `zstd L3/w18`).
    WebDynamic,
    /// Balanced general-purpose HTTP server defaults (`br q=5/w18`, `gz L6`, `zstd L3/w18`).
    Balanced,
    /// Offline static build quality (`br q=9/w22`, `gz L9`, `zstd L11/w22`).
    WebStatic,
}

impl HttpCompressionPreset {
    pub const fn brotli_params(self) -> (i32, i32) {
        match self {
            Self::WebDynamic => (4, 18),
            Self::Balanced => (5, 18),
            Self::WebStatic => (9, 22),
        }
    }

    pub const fn gzip_level(self) -> u32 {
        match self {
            Self::WebDynamic => 5,
            Self::Balanced => 6,
            Self::WebStatic => 9,
        }
    }

    pub const fn zstd_params(self) -> (i32, u32) {
        match self {
            Self::WebDynamic | Self::Balanced => (3, 18),
            Self::WebStatic => (11, 22),
        }
    }
}

/// Stateful, non-blocking, single-threaded incremental HTTP body encoder (`Send`).
pub struct HttpEncoder {
    inner: EncoderInner,
    finished: bool,
}

enum EncoderInner {
    Identity,
    Gzip {
        compress: Compress,
        crc: crc32fast::Hasher,
        total_in: u32,
        header_written: bool,
        level: u32,
    },
    Deflate {
        compress: Compress,
    },
    Zstd {
        encoder: ZstdRawEncoder<'static>,
    },
    Brotli {
        writer: Option<Box<brotli::CompressorWriter<Vec<u8>>>>,
    },
}

impl HttpEncoder {
    /// Creates a new standalone encoder for `encoding` and `preset`.
    pub fn new(encoding: HttpEncoding, preset: HttpCompressionPreset) -> Result<Self> {
        let inner = match encoding {
            HttpEncoding::Identity => EncoderInner::Identity,
            HttpEncoding::Gzip => {
                let level = preset.gzip_level();
                EncoderInner::Gzip {
                    compress: Compress::new(Compression::new(level), false),
                    crc: crc32fast::Hasher::new(),
                    total_in: 0,
                    header_written: false,
                    level,
                }
            }
            HttpEncoding::Deflate => {
                let level = preset.gzip_level();
                // RFC 9110 §8.4.2 HTTP `deflate` uses zlib wrapper (window_bits = true)
                EncoderInner::Deflate {
                    compress: Compress::new(Compression::new(level), true),
                }
            }
            HttpEncoding::Zstd => {
                let (level, wlog) = preset.zstd_params();
                let mut encoder =
                    ZstdRawEncoder::new(level).context("failed to initialize zstd HTTP encoder")?;
                let _ = encoder.set_parameter(CParameter::WindowLog(wlog));
                EncoderInner::Zstd { encoder }
            }
            HttpEncoding::Brotli => {
                let (quality, lgwin) = preset.brotli_params();
                let params = brotli::enc::BrotliEncoderParams {
                    quality,
                    lgwin,
                    ..Default::default()
                };
                let writer = brotli::CompressorWriter::with_params(
                    Vec::with_capacity(8 * 1024),
                    16 * 1024,
                    &params,
                );
                EncoderInner::Brotli {
                    writer: Some(Box::new(writer)),
                }
            }
        };
        Ok(Self {
            inner,
            finished: false,
        })
    }

    /// Pushes an uncompressed chunk and appends any emitted compressed bytes into `out`.
    pub fn push_chunk(&mut self, input: &[u8], out: &mut BytesMut) -> Result<()> {
        if self.finished {
            bail!("HttpEncoder::push_chunk called after finish()");
        }
        if input.is_empty() {
            return Ok(());
        }

        match &mut self.inner {
            EncoderInner::Identity => {
                out.extend_from_slice(input);
                Ok(())
            }
            EncoderInner::Gzip {
                compress,
                crc,
                total_in,
                header_written,
                level,
            } => {
                if !*header_written {
                    write_gzip_header_bytes(out, *level);
                    *header_written = true;
                }
                crc.update(input);
                *total_in = total_in.wrapping_add(input.len() as u32);
                pump_flate_compress(compress, input, out, FlushCompress::None)
            }
            EncoderInner::Deflate { compress } => {
                pump_flate_compress(compress, input, out, FlushCompress::None)
            }
            EncoderInner::Zstd { encoder } => {
                let mut in_buf = InBuffer::around(input);
                let mut scratch = [0u8; STREAM_SCRATCH_BYTES];
                while in_buf.pos() < input.len() {
                    let mut out_buf = OutBuffer::around(&mut scratch[..]);
                    encoder
                        .run(&mut in_buf, &mut out_buf)
                        .context("zstd HTTP push_chunk failed")?;
                    let written = out_buf.as_slice();
                    if !written.is_empty() {
                        out.extend_from_slice(written);
                    }
                }
                Ok(())
            }
            EncoderInner::Brotli { writer } => {
                let Some(w) = writer.as_mut() else {
                    bail!("brotli encoder already finalized");
                };
                w.write_all(input)
                    .context("brotli HTTP push_chunk failed")?;
                drain_vec_into_bytes(w.get_mut(), out);
                Ok(())
            }
        }
    }

    /// Flushes buffered compressed output to `out` (for chunked HTML / low-latency streaming).
    pub fn flush(&mut self, out: &mut BytesMut) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        match &mut self.inner {
            EncoderInner::Identity => Ok(()),
            EncoderInner::Gzip {
                compress,
                header_written,
                level,
                ..
            } => {
                if !*header_written {
                    write_gzip_header_bytes(out, *level);
                    *header_written = true;
                }
                pump_flate_compress(compress, &[], out, FlushCompress::Sync)
            }
            EncoderInner::Deflate { compress } => {
                pump_flate_compress(compress, &[], out, FlushCompress::Sync)
            }
            EncoderInner::Zstd { encoder } => {
                let mut scratch = [0u8; STREAM_SCRATCH_BYTES];
                loop {
                    let mut out_buf = OutBuffer::around(&mut scratch[..]);
                    let rem = encoder
                        .flush(&mut out_buf)
                        .context("zstd HTTP flush failed")?;
                    let written = out_buf.as_slice();
                    if !written.is_empty() {
                        out.extend_from_slice(written);
                    }
                    if rem == 0 {
                        break;
                    }
                }
                Ok(())
            }
            EncoderInner::Brotli { writer } => {
                if let Some(w) = writer.as_mut() {
                    w.flush().context("brotli HTTP flush failed")?;
                    drain_vec_into_bytes(w.get_mut(), out);
                }
                Ok(())
            }
        }
    }

    /// Finalizes the stream and writes all trailing frames/checksums into `out`.
    pub fn finish(&mut self, out: &mut BytesMut) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;

        match &mut self.inner {
            EncoderInner::Identity => Ok(()),
            EncoderInner::Gzip {
                compress,
                crc,
                total_in,
                header_written,
                level,
            } => {
                if !*header_written {
                    write_gzip_header_bytes(out, *level);
                    *header_written = true;
                }
                pump_flate_compress(compress, &[], out, FlushCompress::Finish)?;
                let checksum = crc.clone().finalize();
                out.extend_from_slice(&checksum.to_le_bytes());
                out.extend_from_slice(&total_in.to_le_bytes());
                Ok(())
            }
            EncoderInner::Deflate { compress } => {
                pump_flate_compress(compress, &[], out, FlushCompress::Finish)
            }
            EncoderInner::Zstd { encoder } => {
                let mut scratch = [0u8; STREAM_SCRATCH_BYTES];
                loop {
                    let mut out_buf = OutBuffer::around(&mut scratch[..]);
                    let rem = encoder
                        .finish(&mut out_buf, true)
                        .context("zstd HTTP finish failed")?;
                    let written = out_buf.as_slice();
                    if !written.is_empty() {
                        out.extend_from_slice(written);
                    }
                    if rem == 0 {
                        break;
                    }
                }
                Ok(())
            }
            EncoderInner::Brotli { writer } => {
                if let Some(w) = writer.take() {
                    // Dropping CompressorWriter after into_inner finalizes the Brotli EOS meta-block.
                    let buf = w.into_inner();
                    if !buf.is_empty() {
                        out.extend_from_slice(&buf);
                    }
                }
                Ok(())
            }
        }
    }
}

/// Bounded reusable pool of HTTP compression contexts to avoid per-request malloc/free churn.
///
/// Pools resettable `flate2::Compress` (Gzip + Deflate) and `zstd::stream::raw::Encoder`
/// (`CCtx::reset(SessionOnly)`) instances up to `max_per_codec`. Locks are held for nanoseconds
/// strictly on `pop()`/`push()` and never across `.await`.
#[derive(Clone)]
pub struct EncoderPool {
    inner: Arc<EncoderPoolInner>,
}

struct EncoderPoolInner {
    preset: HttpCompressionPreset,
    max_per_codec: usize,
    gzip: Mutex<Vec<Compress>>,
    deflate: Mutex<Vec<Compress>>,
    zstd: Mutex<Vec<ZstdRawEncoder<'static>>>,
}

impl EncoderPool {
    /// Creates a bounded pool holding at most `max_per_codec` idle encoders per codec.
    pub fn new(max_per_codec: usize, preset: HttpCompressionPreset) -> Self {
        let cap = max_per_codec.clamp(1, 64);
        Self {
            inner: Arc::new(EncoderPoolInner {
                preset,
                max_per_codec: cap,
                gzip: Mutex::new(Vec::with_capacity(cap)),
                deflate: Mutex::new(Vec::with_capacity(cap)),
                zstd: Mutex::new(Vec::with_capacity(cap)),
            }),
        }
    }

    /// Acquires an encoder (reusing a warm reset context if available, else allocating fresh).
    pub fn acquire(&self, encoding: HttpEncoding) -> Result<PooledHttpEncoder> {
        let preset = self.inner.preset;
        let encoder = match encoding {
            HttpEncoding::Gzip => {
                let popped = self.inner.gzip.lock().ok().and_then(|mut g| g.pop());
                let level = preset.gzip_level();
                let compress = match popped {
                    Some(mut c) => {
                        c.reset();
                        c
                    }
                    None => Compress::new(Compression::new(level), false),
                };
                HttpEncoder {
                    inner: EncoderInner::Gzip {
                        compress,
                        crc: crc32fast::Hasher::new(),
                        total_in: 0,
                        header_written: false,
                        level,
                    },
                    finished: false,
                }
            }
            HttpEncoding::Deflate => {
                let popped = self.inner.deflate.lock().ok().and_then(|mut g| g.pop());
                let level = preset.gzip_level();
                let compress = match popped {
                    Some(mut c) => {
                        c.reset();
                        c
                    }
                    None => Compress::new(Compression::new(level), true),
                };
                HttpEncoder {
                    inner: EncoderInner::Deflate { compress },
                    finished: false,
                }
            }
            HttpEncoding::Zstd => {
                let popped = self.inner.zstd.lock().ok().and_then(|mut g| g.pop());
                let encoder = match popped {
                    Some(mut e) => {
                        if e.reinit().is_ok() {
                            e
                        } else {
                            let (lvl, wlog) = preset.zstd_params();
                            let mut fresh = ZstdRawEncoder::new(lvl)?;
                            let _ = fresh.set_parameter(CParameter::WindowLog(wlog));
                            fresh
                        }
                    }
                    None => {
                        let (lvl, wlog) = preset.zstd_params();
                        let mut fresh = ZstdRawEncoder::new(lvl)?;
                        let _ = fresh.set_parameter(CParameter::WindowLog(wlog));
                        fresh
                    }
                };
                HttpEncoder {
                    inner: EncoderInner::Zstd { encoder },
                    finished: false,
                }
            }
            HttpEncoding::Brotli | HttpEncoding::Identity => HttpEncoder::new(encoding, preset)?,
        };

        Ok(PooledHttpEncoder {
            encoder: Some(encoder),
            pool: Arc::clone(&self.inner),
        })
    }

    /// Returns current idle cached counts `(gzip, deflate, zstd)` for telemetry & tests.
    pub fn idle_counts(&self) -> (usize, usize, usize) {
        let g = self.inner.gzip.lock().map(|v| v.len()).unwrap_or(0);
        let d = self.inner.deflate.lock().map(|v| v.len()).unwrap_or(0);
        let z = self.inner.zstd.lock().map(|v| v.len()).unwrap_or(0);
        (g, d, z)
    }
}

/// RAII pooled encoder that automatically resets and returns its context to [`EncoderPool`] on drop.
pub struct PooledHttpEncoder {
    encoder: Option<HttpEncoder>,
    pool: Arc<EncoderPoolInner>,
}

impl PooledHttpEncoder {
    pub fn push_chunk(&mut self, input: &[u8], out: &mut BytesMut) -> Result<()> {
        let Some(enc) = self.encoder.as_mut() else {
            bail!("PooledHttpEncoder already dropped");
        };
        enc.push_chunk(input, out)
    }

    pub fn flush(&mut self, out: &mut BytesMut) -> Result<()> {
        let Some(enc) = self.encoder.as_mut() else {
            bail!("PooledHttpEncoder already dropped");
        };
        enc.flush(out)
    }

    pub fn finish(&mut self, out: &mut BytesMut) -> Result<()> {
        let Some(enc) = self.encoder.as_mut() else {
            bail!("PooledHttpEncoder already dropped");
        };
        enc.finish(out)
    }
}

impl Drop for PooledHttpEncoder {
    fn drop(&mut self) {
        let Some(enc) = self.encoder.take() else {
            return;
        };
        match enc.inner {
            EncoderInner::Gzip { mut compress, .. } => {
                if let Ok(mut slot) = self.pool.gzip.lock() {
                    if slot.len() < self.pool.max_per_codec {
                        compress.reset();
                        slot.push(compress);
                    }
                }
            }
            EncoderInner::Deflate { mut compress } => {
                if let Ok(mut slot) = self.pool.deflate.lock() {
                    if slot.len() < self.pool.max_per_codec {
                        compress.reset();
                        slot.push(compress);
                    }
                }
            }
            EncoderInner::Zstd { mut encoder } => {
                if encoder.reinit().is_ok() {
                    if let Ok(mut slot) = self.pool.zstd.lock() {
                        if slot.len() < self.pool.max_per_codec {
                            slot.push(encoder);
                        }
                    }
                }
            }
            EncoderInner::Identity | EncoderInner::Brotli { .. } => {}
        }
    }
}

fn write_gzip_header_bytes(out: &mut BytesMut, level: u32) {
    let xfl = if level >= 9 {
        2
    } else if level <= 1 {
        4
    } else {
        0
    };
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, xfl, 0x03]);
}

fn drain_vec_into_bytes(src: &mut Vec<u8>, dst: &mut BytesMut) {
    if !src.is_empty() {
        dst.extend_from_slice(src);
        src.clear();
    }
}

fn pump_flate_compress(
    compress: &mut Compress,
    input: &[u8],
    out: &mut BytesMut,
    flush: FlushCompress,
) -> Result<()> {
    let mut in_pos = 0usize;
    let mut scratch = [0u8; STREAM_SCRATCH_BYTES];
    loop {
        let before_in = compress.total_in();
        let before_out = compress.total_out();
        let status = compress
            .compress(&input[in_pos..], &mut scratch, flush)
            .context("flate2 HTTP compress failed")?;
        let consumed = (compress.total_in() - before_in) as usize;
        let produced = (compress.total_out() - before_out) as usize;
        in_pos += consumed;
        if produced > 0 {
            out.extend_from_slice(&scratch[..produced]);
        }
        match status {
            flate2::Status::StreamEnd => break,
            flate2::Status::Ok | flate2::Status::BufError => {
                if matches!(flush, FlushCompress::None) && in_pos >= input.len() && produced == 0 {
                    break;
                }
                if matches!(flush, FlushCompress::Sync) && in_pos >= input.len() && produced == 0 {
                    break;
                }
                if matches!(flush, FlushCompress::Finish) && consumed == 0 && produced == 0 {
                    break;
                }
            }
        }
    }
    Ok(())
}
