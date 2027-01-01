//! Pure-std RFC 6455 WebSocket upgrade, framing, and live telemetry stream (`/ws/v1/c/{conn_id}/telemetry`).

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dinkydb_sec::sha1_bytes;
use serde_json::json;

use crate::backend::Backend;
use crate::http::ConnReader;
use crate::types::{TelemetryClientMsg, TelemetryDeltasDto};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_CLIENT_FRAME_BYTES: usize = 64 * 1024;

pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

/// Computes RFC 6455 `Sec-WebSocket-Accept` from `Sec-WebSocket-Key` using `dinkydb_sec::sha1_bytes`.
pub fn compute_ws_accept(sec_key: &str) -> String {
    let mut input = String::with_capacity(sec_key.len() + WS_GUID.len());
    input.push_str(sec_key.trim());
    input.push_str(WS_GUID);
    let digest = sha1_bytes(input.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Decoded single WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// Writes an unmasked server-to-client RFC 6455 WebSocket frame.
pub fn write_ws_frame<W: Write>(writer: &mut W, opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len < 126 {
        header.push(len as u8);
    } else if len <= 0xFFFF {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Reads and unmasks a single client-to-server RFC 6455 WebSocket frame.
pub fn read_ws_frame<R: Read>(reader: &mut R) -> io::Result<WsFrame> {
    let mut head = [0u8; 2];
    reader.read_exact(&mut head)?;
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    let len_code = head[1] & 0x7F;

    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext)?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext)?;
            let v = u64::from_be_bytes(ext);
            usize::try_from(v)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?
        }
        _ => unreachable!(),
    };

    if payload_len > MAX_CLIENT_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "websocket client frame exceeds 64 KiB cap",
        ));
    }

    let mask_key = if masked {
        let mut k = [0u8; 4];
        reader.read_exact(&mut k)?;
        Some(k)
    } else {
        None
    };

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload)?;
    }
    if let Some(mask) = mask_key {
        for (idx, b) in payload.iter_mut().enumerate() {
            *b ^= mask[idx & 3];
        }
    }

    Ok(WsFrame { opcode, payload })
}

/// Runs the RFC 6455 telemetry stream after the HTTP `101 Switching Protocols` response is written.
pub fn run_telemetry_ws(conn: &mut ConnReader, backend: Arc<dyn Backend>, shutdown: &AtomicBool) {
    let mut interval = Duration::from_millis(1000);
    let mut target_db: Option<String> = backend.summary().active_db;
    let mut include_sessions = true;

    let mut prev_ts: Option<Instant> = None;
    let mut prev_queries: u64 = 0;
    let mut prev_wal_bytes: u64 = 0;
    let mut next_push = Instant::now();

    let _ = conn.set_read_timeout(Some(Duration::from_millis(150)));
    let _ = conn.set_write_timeout(Some(Duration::from_secs(5)));

    while !shutdown.load(Ordering::Acquire) {
        // 1. Drain any pending client message (`subscribe`, `ping`, or close).
        match read_ws_frame(conn) {
            Ok(frame) => match frame.opcode {
                OP_CLOSE => {
                    let _ = write_ws_frame(conn, OP_CLOSE, &[]);
                    break;
                }
                OP_PING => {
                    if write_ws_frame(conn, OP_PONG, &frame.payload).is_err() {
                        break;
                    }
                }
                OP_TEXT => {
                    if let Ok(text) = std::str::from_utf8(&frame.payload) {
                        match serde_json::from_str::<TelemetryClientMsg>(text) {
                            Ok(TelemetryClientMsg::Subscribe {
                                interval_ms,
                                db,
                                include_sessions: inc,
                            }) => {
                                if let Some(ms) = interval_ms {
                                    interval = Duration::from_millis(ms.clamp(500, 10_000));
                                }
                                if let Some(d) = db {
                                    target_db = if d.trim().is_empty() { None } else { Some(d) };
                                }
                                if let Some(flag) = inc {
                                    include_sessions = flag;
                                }
                                next_push = Instant::now();
                            }
                            Ok(TelemetryClientMsg::Ping) => {
                                let pong = json!({
                                    "type": "pong",
                                    "ts_ms": unix_now_ms(),
                                });
                                if write_ws_frame(conn, OP_TEXT, pong.to_string().as_bytes())
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(e) => {
                                let err = json!({
                                    "type": "error",
                                    "code": "invalid_params",
                                    "message": format!("invalid websocket message: {e}"),
                                });
                                if write_ws_frame(conn, OP_TEXT, err.to_string().as_bytes())
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
                _ => {}
            },
            Err(ref e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }

        // 2. Emit periodic telemetry frame when due.
        let now = Instant::now();
        if now >= next_push {
            next_push = now + interval;
            match backend.server_status() {
                Ok(server_status) => {
                    let db_stats = match target_db.as_deref() {
                        Some(db) => backend.db_stats(db).ok().flatten(),
                        None => None,
                    };
                    let sessions = if include_sessions && backend.supports_processlist() {
                        backend.list_sessions().unwrap_or_default()
                    } else {
                        Vec::new()
                    };

                    let dt_secs = prev_ts
                        .map(|t| now.saturating_duration_since(t).as_secs_f64())
                        .unwrap_or(0.0);
                    let cur_wal = db_stats.as_ref().map(|s| s.wal_bytes_written).unwrap_or(0);
                    let qps = if dt_secs > 0.01 {
                        server_status.total_queries.saturating_sub(prev_queries) as f64 / dt_secs
                    } else {
                        0.0
                    };
                    let wal_bps = if dt_secs > 0.01 {
                        cur_wal.saturating_sub(prev_wal_bytes) as f64 / dt_secs
                    } else {
                        0.0
                    };
                    let pool_hit_ratio = db_stats
                        .as_ref()
                        .map(|s| {
                            let total = s.pool_hits.saturating_add(s.pool_misses);
                            if total == 0 {
                                1.0
                            } else {
                                s.pool_hits as f64 / total as f64
                            }
                        })
                        .unwrap_or(1.0);

                    prev_ts = Some(now);
                    prev_queries = server_status.total_queries;
                    prev_wal_bytes = cur_wal;

                    let payload = json!({
                        "type": "telemetry",
                        "ts_ms": unix_now_ms(),
                        "server_status": server_status,
                        "db_stats": db_stats,
                        "deltas": TelemetryDeltasDto {
                            qps,
                            pool_hit_ratio,
                            wal_bytes_per_sec: wal_bps,
                        },
                        "sessions": sessions,
                    });
                    if write_ws_frame(conn, OP_TEXT, payload.to_string().as_bytes()).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let (_, code, _) = e.status_and_code();
                    let err = json!({
                        "type": "error",
                        "code": code,
                        "message": e.to_string(),
                    });
                    if write_ws_frame(conn, OP_TEXT, err.to_string().as_bytes()).is_err() {
                        break;
                    }
                }
            }
        }
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rfc6455_accept_key_matches_standard_test_vector() {
        // RFC 6455 Section 1.3 canonical test vector
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn encodes_and_decodes_masked_and_unmasked_frames() {
        let mut wire = Vec::new();
        write_ws_frame(&mut wire, OP_TEXT, b"hello dinky").unwrap();
        let decoded = read_ws_frame(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(decoded.opcode, OP_TEXT);
        assert_eq!(decoded.payload, b"hello dinky");

        // Build a masked client frame manually.
        let mask = [0x37u8, 0xfa, 0x21, 0x3d];
        let plain = b"{\"type\":\"ping\"}";
        let mut masked_wire = vec![0x80 | OP_TEXT, 0x80 | (plain.len() as u8)];
        masked_wire.extend_from_slice(&mask);
        for (i, b) in plain.iter().enumerate() {
            masked_wire.push(b ^ mask[i & 3]);
        }
        let unmasked = read_ws_frame(&mut Cursor::new(&masked_wire)).unwrap();
        assert_eq!(unmasked.opcode, OP_TEXT);
        assert_eq!(unmasked.payload, plain);
    }
}
