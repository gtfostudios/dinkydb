use std::io::Write;

use anyhow::{bail, Context, Result};
use bytes::BytesMut;
use zstd::stream::raw::{Decoder as ZstdRawDecoder, InBuffer, Operation, OutBuffer};

use super::negotiate::HttpEncoding;

/// Hard safety ceilings for incremental HTTP request/proxy body decompression (`HttpDecoder`).
#[derive(Debug, Clone, Copy)]
pub struct HttpDecodeLimits {
    /// Absolute maximum uncompressed bytes permitted across the entire HTTP body.
    pub max_output_bytes: u64,
    /// Maximum allowed expansion ratio (`out / in`) once `ratio_grace_bytes` have been produced.
    pub max_ratio: f64,
    /// Minimum uncompressed output bytes before ratio enforcement triggers.
    pub ratio_grace_bytes: u64,
}

impl Default for HttpDecodeLimits {
    fn default() -> Self {
        Self {
            max_output_bytes: 32 * 1024 * 1024, // 32 MiB
            max_ratio: 100.0,
            ratio_grace_bytes: 1024 * 1024, // 1 MiB grace
        }
    }
}

/// Internal `Write` sink that aborts decompression mid-chunk as soon as byte or ratio caps trip.
struct BoundedDecodeSink {
    buf: BytesMut,
    total_in: u64,
    total_out: u64,
    limits: HttpDecodeLimits,
}

impl BoundedDecodeSink {
    fn new(limits: HttpDecodeLimits) -> Self {
        Self {
            buf: BytesMut::with_capacity(64 * 1024),
            total_in: 0,
            total_out: 0,
            limits,
        }
    }

    fn record_input(&mut self, len: usize) {
        self.total_in = self.total_in.saturating_add(len as u64);
    }

    fn check_limits(&mut self, add_len: usize) -> std::io::Result<()> {
        let next_out = self.total_out.saturating_add(add_len as u64);
        if next_out > self.limits.max_output_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "HTTP decompression aborted: output {} exceeds limit {} bytes",
                    next_out, self.limits.max_output_bytes
                ),
            ));
        }
        if next_out >= self.limits.ratio_grace_bytes {
            let denom = self.total_in.max(1) as f64;
            let ratio = (next_out as f64) / denom;
            if ratio > self.limits.max_ratio {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "HTTP decompression bomb aborted: ratio {:.1}x exceeds limit {:.1}x",
                        ratio, self.limits.max_ratio
                    ),
                ));
            }
        }
        self.total_out = next_out;
        Ok(())
    }

    fn check_and_push(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.check_limits(data.len())?;
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn drain_into(&mut self, out: &mut BytesMut) {
        if !self.buf.is_empty() {
            if out.is_empty() {
                // O(1) pointer swap avoids a full-body memcpy on cleared caller buffers.
                std::mem::swap(&mut self.buf, out);
            } else {
                out.extend_from_slice(&self.buf);
                self.buf.clear();
            }
        }
    }
}

impl Write for BoundedDecodeSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.check_and_push(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Hardened incremental HTTP body decoder (`Send`) with mid-stream zip-bomb protection.
pub struct HttpDecoder {
    inner: DecoderInner,
    finished: bool,
}

enum DecoderInner {
    Identity {
        sink: BoundedDecodeSink,
    },
    Gzip {
        writer: Option<flate2::write::GzDecoder<BoundedDecodeSink>>,
    },
    Deflate {
        writer: Option<flate2::write::ZlibDecoder<BoundedDecodeSink>>,
    },
    RawDeflate {
        writer: Option<flate2::write::DeflateDecoder<BoundedDecodeSink>>,
    },
    Brotli {
        writer: Option<Box<brotli::DecompressorWriter<BoundedDecodeSink>>>,
    },
    Zstd {
        decoder: ZstdRawDecoder<'static>,
        sink: BoundedDecodeSink,
        /// Reusable 64 KiB scratch avoiding per-chunk 16 KiB stack zero-initialization.
        scratch: Vec<u8>,
    },
}

impl HttpDecoder {
    /// Creates an incremental HTTP body decoder enforcing `limits`.
    pub fn new(encoding: HttpEncoding, limits: HttpDecodeLimits) -> Result<Self> {
        let sink = BoundedDecodeSink::new(limits);
        let inner = match encoding {
            HttpEncoding::Identity => DecoderInner::Identity { sink },
            HttpEncoding::Gzip => DecoderInner::Gzip {
                writer: Some(flate2::write::GzDecoder::new(sink)),
            },
            HttpEncoding::Deflate => DecoderInner::Deflate {
                writer: Some(flate2::write::ZlibDecoder::new(sink)),
            },
            HttpEncoding::Brotli => DecoderInner::Brotli {
                writer: Some(Box::new(brotli::DecompressorWriter::new(sink, 64 * 1024))),
            },
            HttpEncoding::Zstd => DecoderInner::Zstd {
                decoder: ZstdRawDecoder::new().context("failed to initialize zstd HTTP decoder")?,
                sink,
                scratch: vec![0u8; 64 * 1024],
            },
        };
        Ok(Self {
            inner,
            finished: false,
        })
    }

    /// Creates an incremental raw RFC 1951 DEFLATE decoder (for servers that send headerless
    /// deflate under `Content-Encoding: deflate`) enforcing `limits`.
    pub fn new_raw_deflate(limits: HttpDecodeLimits) -> Result<Self> {
        let sink = BoundedDecodeSink::new(limits);
        Ok(Self {
            inner: DecoderInner::RawDeflate {
                writer: Some(flate2::write::DeflateDecoder::new(sink)),
            },
            finished: false,
        })
    }

    /// Feeds a compressed chunk and appends decoded bytes into `out`, aborting immediately on bomb caps.
    pub fn push_chunk(&mut self, input: &[u8], out: &mut BytesMut) -> Result<()> {
        if self.finished {
            bail!("HttpDecoder::push_chunk called after finish()");
        }
        if input.is_empty() {
            return Ok(());
        }

        match &mut self.inner {
            DecoderInner::Identity { sink } => {
                sink.record_input(input.len());
                sink.check_limits(input.len())?;
                out.extend_from_slice(input);
                Ok(())
            }
            DecoderInner::Gzip { writer } => {
                let Some(w) = writer.as_mut() else {
                    bail!("gzip HTTP decoder already finalized");
                };
                w.get_mut().record_input(input.len());
                w.write_all(input).context("gzip HTTP decode failed")?;
                w.get_mut().drain_into(out);
                Ok(())
            }
            DecoderInner::Deflate { writer } => {
                let Some(w) = writer.as_mut() else {
                    bail!("deflate HTTP decoder already finalized");
                };
                w.get_mut().record_input(input.len());
                w.write_all(input).context("deflate HTTP decode failed")?;
                w.get_mut().drain_into(out);
                Ok(())
            }
            DecoderInner::RawDeflate { writer } => {
                let Some(w) = writer.as_mut() else {
                    bail!("raw deflate HTTP decoder already finalized");
                };
                w.get_mut().record_input(input.len());
                w.write_all(input)
                    .context("raw deflate HTTP decode failed")?;
                w.get_mut().drain_into(out);
                Ok(())
            }
            DecoderInner::Brotli { writer } => {
                let Some(w) = writer.as_mut() else {
                    bail!("brotli HTTP decoder already finalized");
                };
                w.get_mut().record_input(input.len());
                w.write_all(input).context("brotli HTTP decode failed")?;
                w.get_mut().drain_into(out);
                Ok(())
            }
            DecoderInner::Zstd {
                decoder,
                sink,
                scratch,
            } => {
                sink.record_input(input.len());
                let mut in_buf = InBuffer::around(input);
                while in_buf.pos() < input.len() {
                    let prev_in = in_buf.pos();
                    let mut out_buf = OutBuffer::around(&mut scratch[..]);
                    decoder
                        .run(&mut in_buf, &mut out_buf)
                        .context("zstd HTTP decode failed")?;
                    let produced = out_buf.as_slice();
                    if !produced.is_empty() {
                        sink.check_limits(produced.len())?;
                        out.extend_from_slice(produced);
                    } else if in_buf.pos() == prev_in {
                        break;
                    }
                }
                Ok(())
            }
        }
    }

    /// Finalizes decoding and validates stream termination (rejecting truncated frames).
    pub fn finish(&mut self, out: &mut BytesMut) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;

        match &mut self.inner {
            DecoderInner::Identity { sink } => {
                sink.drain_into(out);
                Ok(())
            }
            DecoderInner::Gzip { writer } => {
                if let Some(w) = writer.take() {
                    let mut sink = w
                        .finish()
                        .context("gzip HTTP stream truncated or corrupt")?;
                    sink.drain_into(out);
                }
                Ok(())
            }
            DecoderInner::Deflate { writer } => {
                if let Some(w) = writer.take() {
                    let mut sink = w
                        .finish()
                        .context("deflate HTTP stream truncated or corrupt")?;
                    sink.drain_into(out);
                }
                Ok(())
            }
            DecoderInner::RawDeflate { writer } => {
                if let Some(w) = writer.take() {
                    let mut sink = w
                        .finish()
                        .context("raw deflate HTTP stream truncated or corrupt")?;
                    sink.drain_into(out);
                }
                Ok(())
            }
            DecoderInner::Brotli { writer } => {
                if let Some(mut w) = writer.take() {
                    w.flush().context("brotli HTTP flush on finish failed")?;
                    let mut sink = w
                        .into_inner()
                        .map_err(|_| anyhow::anyhow!("brotli HTTP stream truncated or corrupt"))?;
                    sink.drain_into(out);
                }
                Ok(())
            }
            DecoderInner::Zstd {
                decoder,
                sink,
                scratch,
            } => {
                loop {
                    let mut out_buf = OutBuffer::around(&mut scratch[..]);
                    let rem = decoder
                        .finish(&mut out_buf, true)
                        .context("zstd HTTP finish failed")?;
                    let produced = out_buf.as_slice();
                    if !produced.is_empty() {
                        sink.check_limits(produced.len())?;
                        out.extend_from_slice(produced);
                    }
                    if rem == 0 {
                        break;
                    }
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::encoder::{
        EncoderPool, HttpCompressionPreset, HttpEncoder, PooledHttpEncoder,
    };
    use super::*;

    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn http_types_are_tokio_send_sync() {
        assert_send::<HttpEncoder>();
        assert_send::<PooledHttpEncoder>();
        assert_send::<HttpDecoder>();
        assert_send_sync::<EncoderPool>();
    }

    #[test]
    fn incremental_chunked_roundtrip_and_pool_reuse() {
        let pool = EncoderPool::new(4, HttpCompressionPreset::WebDynamic);
        let payload =
            b"<div class=\"sample-card\">Hello Sqwsh HTTP! 0123456789</div>\n".repeat(400);

        for enc_kind in [
            HttpEncoding::Zstd,
            HttpEncoding::Brotli,
            HttpEncoding::Gzip,
            HttpEncoding::Deflate,
            HttpEncoding::Identity,
        ] {
            // Run 5 sequential requests per codec to verify reset() & pool reuse!
            for _ in 0..5 {
                let mut encoder = pool.acquire(enc_kind).unwrap();
                let mut wire = BytesMut::new();
                for (idx, chunk) in payload.chunks(1024).enumerate() {
                    encoder.push_chunk(chunk, &mut wire).unwrap();
                    if idx % 7 == 0 {
                        encoder.flush(&mut wire).unwrap();
                    }
                }
                encoder.finish(&mut wire).unwrap();
                drop(encoder);

                if enc_kind != HttpEncoding::Identity {
                    assert!(
                        wire.len() < payload.len() / 3,
                        "expected strong compression for {enc_kind:?}"
                    );
                }

                let mut decoder = HttpDecoder::new(enc_kind, HttpDecodeLimits::default()).unwrap();
                let mut decoded = BytesMut::new();
                for chunk in wire.chunks(512) {
                    decoder.push_chunk(chunk, &mut decoded).unwrap();
                }
                decoder.finish(&mut decoded).unwrap();
                assert_eq!(
                    &decoded[..],
                    &payload[..],
                    "roundtrip mismatch for {enc_kind:?}"
                );
            }
        }

        let (g, d, z) = pool.idle_counts();
        assert_eq!(
            (g, d, z),
            (1, 1, 1),
            "pool should reuse a single reset context per codec"
        );
    }

    #[test]
    fn http_decoder_blocks_zip_bombs_mid_stream() {
        // 4 MiB of zeros compresses to a few kilobytes -> massive ratio & byte bomb
        let zeros = vec![0u8; 4 * 1024 * 1024];
        let limits = HttpDecodeLimits {
            max_output_bytes: 2 * 1024 * 1024,
            max_ratio: 50.0,
            ratio_grace_bytes: 256 * 1024,
        };

        for enc_kind in [
            HttpEncoding::Zstd,
            HttpEncoding::Brotli,
            HttpEncoding::Gzip,
            HttpEncoding::Deflate,
        ] {
            let mut enc = HttpEncoder::new(enc_kind, HttpCompressionPreset::WebDynamic).unwrap();
            let mut wire = BytesMut::new();
            enc.push_chunk(&zeros, &mut wire).unwrap();
            enc.finish(&mut wire).unwrap();

            let mut dec = HttpDecoder::new(enc_kind, limits).unwrap();
            let mut out = BytesMut::new();
            let mut tripped = false;
            for chunk in wire.chunks(1024) {
                if dec.push_chunk(chunk, &mut out).is_err() {
                    tripped = true;
                    break;
                }
            }
            if !tripped && dec.finish(&mut out).is_err() {
                tripped = true;
            }
            assert!(tripped, "bomb limit failed to trip for {enc_kind:?}");
            assert!(
                out.len() as u64 <= limits.max_output_bytes,
                "decoder exceeded hard output ceiling for {enc_kind:?}"
            );
        }
    }
}
