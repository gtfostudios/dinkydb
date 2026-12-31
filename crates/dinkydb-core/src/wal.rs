//! Group-committed, BLAKE3-authenticated Write-Ahead Log (`WAL`) and atomic crash recovery.
//!
//! Each committed transaction is serialized as ONE self-contained, BLAKE3-tagged `TxCommitBatch`
//! frame. On recovery after a sudden power cut, any torn tail frame fails BLAKE3 verification and
//! is cleanly ignored — guaranteeing all-or-nothing transaction atomicity without multi-pass undo.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use dinkydb_io::{IoError, WalIo};
use dinkydb_sec::blake3_page_checksum;

use crate::{CoreError, DurabilityMode};

const WAL_MAGIC: &[u8; 4] = b"DWAL";
const WAL_HEADER_LEN: usize = 41; // 4 magic + 4 payload_len + 8 lsn + 8 commit_ts + 16 blake3 + 1 kind

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalFrameKind {
    TxCommitBatch = 1,
    Checkpoint = 2,
}

impl WalFrameKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::TxCommitBatch),
            2 => Some(Self::Checkpoint),
            _ => None,
        }
    }
}

/// Logical mutation recorded inside an atomic `TxCommitBatch` WAL frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalOp {
    CreateTable {
        table: String,
    },
    DropTable {
        table: String,
    },
    Put {
        table: String,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        table: String,
        key: Vec<u8>,
    },
}

/// A decoded, BLAKE3-verified transaction commit batch recovered from the WAL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredBatch {
    pub lsn: u64,
    pub commit_ts: u64,
    pub ops: Vec<WalOp>,
}

/// Summary of WAL startup recovery.
#[derive(Debug, Clone)]
pub struct WalRecoveryReport {
    pub batches: Vec<RecoveredBatch>,
    pub max_lsn: u64,
    pub max_commit_ts: u64,
    pub valid_end_offset: usize,
    pub truncated_tail_bytes: usize,
}

/// Telemetry counters for group-commit efficiency.
#[derive(Debug, Clone, Copy, Default)]
pub struct WalStats {
    pub frames_written: u64,
    pub sync_calls: u64,
    pub group_batches: u64,
    pub bytes_written: u64,
}

fn encode_ops(ops: &[WalOp]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for op in ops {
        match op {
            WalOp::CreateTable { table } => {
                out.push(1);
                let tb = table.as_bytes();
                out.extend_from_slice(&(tb.len() as u32).to_le_bytes());
                out.extend_from_slice(tb);
            }
            WalOp::DropTable { table } => {
                out.push(2);
                let tb = table.as_bytes();
                out.extend_from_slice(&(tb.len() as u32).to_le_bytes());
                out.extend_from_slice(tb);
            }
            WalOp::Put { table, key, value } => {
                out.push(3);
                let tb = table.as_bytes();
                out.extend_from_slice(&(tb.len() as u32).to_le_bytes());
                out.extend_from_slice(tb);
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&(value.len() as u32).to_le_bytes());
                out.extend_from_slice(value);
            }
            WalOp::Delete { table, key } => {
                out.push(4);
                let tb = table.as_bytes();
                out.extend_from_slice(&(tb.len() as u32).to_le_bytes());
                out.extend_from_slice(tb);
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(key);
            }
        }
    }
    out
}

fn decode_ops(bytes: &[u8]) -> Option<Vec<WalOp>> {
    if bytes.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes(bytes[0..4].try_into().ok()?) as usize;
    let mut pos = 4usize;
    let mut ops = Vec::with_capacity(count.min(4096));

    let read_slice = |buf: &[u8], cursor: &mut usize| -> Option<Vec<u8>> {
        if *cursor + 4 > buf.len() {
            return None;
        }
        let len = u32::from_le_bytes(buf[*cursor..*cursor + 4].try_into().ok()?) as usize;
        *cursor += 4;
        if *cursor + len > buf.len() {
            return None;
        }
        let slice = buf[*cursor..*cursor + len].to_vec();
        *cursor += len;
        Some(slice)
    };

    for _ in 0..count {
        let tag = *bytes.get(pos)?;
        pos += 1;
        match tag {
            1 => {
                let tb = read_slice(bytes, &mut pos)?;
                let table = String::from_utf8(tb).ok()?;
                ops.push(WalOp::CreateTable { table });
            }
            2 => {
                let tb = read_slice(bytes, &mut pos)?;
                let table = String::from_utf8(tb).ok()?;
                ops.push(WalOp::DropTable { table });
            }
            3 => {
                let tb = read_slice(bytes, &mut pos)?;
                let table = String::from_utf8(tb).ok()?;
                let key = read_slice(bytes, &mut pos)?;
                let value = read_slice(bytes, &mut pos)?;
                ops.push(WalOp::Put { table, key, value });
            }
            4 => {
                let tb = read_slice(bytes, &mut pos)?;
                let table = String::from_utf8(tb).ok()?;
                let key = read_slice(bytes, &mut pos)?;
                ops.push(WalOp::Delete { table, key });
            }
            _ => return None,
        }
    }
    if pos != bytes.len() {
        return None;
    }
    Some(ops)
}

/// Encodes one BLAKE3-authenticated WAL frame.
pub fn encode_wal_frame(lsn: u64, commit_ts: u64, kind: WalFrameKind, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(WAL_HEADER_LEN + payload.len());
    buf.extend_from_slice(WAL_MAGIC);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&lsn.to_le_bytes());
    buf.extend_from_slice(&commit_ts.to_le_bytes());
    // Reserve 16 bytes for BLAKE3 tag at [24..40].
    buf.extend_from_slice(&[0u8; 16]);
    buf.push(kind as u8);
    buf.extend_from_slice(payload);

    let tag = blake3_page_checksum(lsn, commit_ts, &buf[40..]);
    buf[24..40].copy_from_slice(&tag);
    buf
}

/// Scans a WAL byte stream from offset 0, authenticating every frame with BLAKE3 and stopping
/// cleanly at the first torn or corrupted tail frame.
pub fn recover_wal_bytes(raw: &[u8]) -> WalRecoveryReport {
    let mut pos = 0usize;
    let mut batches = Vec::new();
    let mut max_lsn = 0u64;
    let mut max_commit_ts = 0u64;

    while pos + WAL_HEADER_LEN <= raw.len() {
        if &raw[pos..pos + 4] != WAL_MAGIC {
            break;
        }
        let payload_len = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let frame_end = match pos
            .checked_add(WAL_HEADER_LEN)
            .and_then(|v| v.checked_add(payload_len))
        {
            Some(end) if end <= raw.len() => end,
            _ => break, // Torn tail frame
        };
        let lsn = u64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap());
        let commit_ts = u64::from_le_bytes(raw[pos + 16..pos + 24].try_into().unwrap());
        let stored_tag: [u8; 16] = raw[pos + 24..pos + 40].try_into().unwrap();
        let expected_tag = blake3_page_checksum(lsn, commit_ts, &raw[pos + 40..frame_end]);

        if !dinkydb_sec::ct_eq_fixed(&stored_tag, &expected_tag) {
            break; // Torn or corrupted frame
        }
        if lsn <= max_lsn {
            break; // Non-monotonic / stale tail
        }
        let Some(kind) = WalFrameKind::from_u8(raw[pos + 40]) else {
            break;
        };
        let payload = &raw[pos + WAL_HEADER_LEN..frame_end];

        match kind {
            WalFrameKind::TxCommitBatch => {
                let Some(ops) = decode_ops(payload) else {
                    break;
                };
                batches.push(RecoveredBatch {
                    lsn,
                    commit_ts,
                    ops,
                });
            }
            WalFrameKind::Checkpoint => {
                // Checkpoint marker indicates all prior frames were persisted to the main .dinky file.
                batches.clear();
            }
        }
        max_lsn = lsn;
        max_commit_ts = max_commit_ts.max(commit_ts);
        pos = frame_end;
    }

    WalRecoveryReport {
        batches,
        max_lsn,
        max_commit_ts,
        valid_end_offset: pos,
        truncated_tail_bytes: raw.len().saturating_sub(pos),
    }
}

struct PendingCommit {
    ticket: u64,
    frame_bytes: Vec<u8>,
}

struct GroupCommitState {
    queue: VecDeque<PendingCommit>,
    flushing: bool,
    completed_ticket: u64,
    last_error: Option<String>,
    next_ticket: u64,
}

#[repr(align(64))]
struct CachePadded<T>(T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Leader-follower group-committed WAL coordinator.
///
/// Under single-writer traffic, the caller immediately flushes with zero sleep overhead.
/// Under multi-writer contention (e.g. 8–64 concurrent transactions), all writers arriving
/// while a leader is executing `fdatasync` coalesce automatically into the very next single
/// `append` + `fdatasync` batch.
pub struct GroupCommitWal {
    io: Arc<dyn WalIo>,
    durability: DurabilityMode,
    group_commit_window_us: u64,
    next_lsn: CachePadded<AtomicU64>,
    state: Mutex<GroupCommitState>,
    cvar: Condvar,
    frames_written: CachePadded<AtomicU64>,
    sync_calls: CachePadded<AtomicU64>,
    group_batches: CachePadded<AtomicU64>,
    bytes_written: CachePadded<AtomicU64>,
    last_batch_len: CachePadded<AtomicU64>,
}

impl GroupCommitWal {
    pub fn new(io: Arc<dyn WalIo>, durability: DurabilityMode, initial_lsn: u64) -> Self {
        Self::with_window(io, durability, initial_lsn, 0)
    }

    pub fn with_window(
        io: Arc<dyn WalIo>,
        durability: DurabilityMode,
        initial_lsn: u64,
        group_commit_window_us: u64,
    ) -> Self {
        Self {
            io,
            durability,
            group_commit_window_us,
            next_lsn: CachePadded(AtomicU64::new(initial_lsn.saturating_add(1))),
            state: Mutex::new(GroupCommitState {
                queue: VecDeque::new(),
                flushing: false,
                completed_ticket: 0,
                last_error: None,
                next_ticket: 1,
            }),
            cvar: Condvar::new(),
            frames_written: CachePadded(AtomicU64::new(0)),
            sync_calls: CachePadded(AtomicU64::new(0)),
            group_batches: CachePadded(AtomicU64::new(0)),
            bytes_written: CachePadded(AtomicU64::new(0)),
            last_batch_len: CachePadded(AtomicU64::new(1)),
        }
    }

    /// Appends and durably commits a transaction's write-set using leader-follower group commit.
    pub fn append_commit_batch(&self, commit_ts: u64, ops: &[WalOp]) -> Result<u64, CoreError> {
        let lsn = self.next_lsn.fetch_add(1, Ordering::AcqRel);
        let payload = encode_ops(ops);
        let frame_bytes = encode_wal_frame(lsn, commit_ts, WalFrameKind::TxCommitBatch, &payload);
        self.enqueue_and_flush(frame_bytes)?;
        Ok(lsn)
    }

    /// Writes a checkpoint marker and truncates the WAL cleanly after pages are flushed.
    pub fn truncate_after_checkpoint(&self) -> Result<(), CoreError> {
        let mut st = self.state.lock().unwrap();
        while st.flushing {
            st = self.cvar.wait(st).unwrap();
        }
        st.flushing = true;
        drop(st);

        let res = self.io.truncate_zero();

        let mut st = self.state.lock().unwrap();
        st.flushing = false;
        self.cvar.notify_all();
        res.map_err(CoreError::Io)
    }

    fn enqueue_and_flush(&self, frame_bytes: Vec<u8>) -> Result<(), CoreError> {
        let mut st = self.state.lock().unwrap();
        let my_ticket = st.next_ticket;
        st.next_ticket += 1;
        st.queue.push_back(PendingCommit {
            ticket: my_ticket,
            frame_bytes,
        });

        // Wait until either our ticket has been flushed by a leader or it is our turn to lead.
        while st.completed_ticket < my_ticket {
            if !st.flushing {
                // Adaptive group-commit coalescing: zero delay for single-writer traffic, and a
                // bounded wait up to `min(group_commit_window_us, 250us)` only when recent batches
                // saw concurrent writers arriving together.
                if self.durability == DurabilityMode::GroupCommit
                    && self.group_commit_window_us > 0
                    && st.queue.len() == 1
                    && self.last_batch_len.load(Ordering::Relaxed) > 1
                {
                    let wait =
                        std::time::Duration::from_micros(self.group_commit_window_us.min(250));
                    let (next_st, _) = self.cvar.wait_timeout(st, wait).unwrap();
                    st = next_st;
                    if st.completed_ticket >= my_ticket {
                        break;
                    }
                    if st.flushing {
                        continue;
                    }
                }
                // Become the group-commit leader and drain every currently queued commit frame.
                st.flushing = true;
                let drained: Vec<PendingCommit> = st.queue.drain(..).collect();
                drop(st);

                let batch_count = drained.len() as u64;
                self.last_batch_len.store(batch_count, Ordering::Relaxed);
                let max_ticket = drained.last().map_or(my_ticket, |p| p.ticket);
                let total_bytes: usize = drained.iter().map(|p| p.frame_bytes.len()).sum();
                let mut combined = Vec::with_capacity(total_bytes);
                for item in drained {
                    combined.extend_from_slice(&item.frame_bytes);
                }

                // Perform 1 append + (if durable mode) 1 fdatasync outside the queue mutex!
                let io_res: Result<(), IoError> = (|| {
                    self.io.append(&combined)?;
                    if matches!(
                        self.durability,
                        DurabilityMode::StrictFsync | DurabilityMode::GroupCommit
                    ) {
                        self.io.sync_data()?;
                        self.sync_calls.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(())
                })();

                self.frames_written
                    .fetch_add(batch_count, Ordering::Relaxed);
                self.group_batches.fetch_add(1, Ordering::Relaxed);
                self.bytes_written
                    .fetch_add(combined.len() as u64, Ordering::Relaxed);

                st = self.state.lock().unwrap();
                st.flushing = false;
                match io_res {
                    Ok(()) => {
                        st.completed_ticket = st.completed_ticket.max(max_ticket);
                        st.last_error = None;
                        self.cvar.notify_all();
                    }
                    Err(e) => {
                        st.last_error = Some(e.to_string());
                        self.cvar.notify_all();
                        return Err(CoreError::Io(e));
                    }
                }
            } else {
                st = self.cvar.wait(st).unwrap();
                if st.completed_ticket < my_ticket {
                    if let Some(ref err_msg) = st.last_error {
                        return Err(CoreError::Config(format!("WAL flush failed: {err_msg}")));
                    }
                }
            }
        }
        Ok(())
    }

    /// Reads and verifies all durable frames from the underlying WAL stream.
    pub fn recover(io: &dyn WalIo) -> Result<WalRecoveryReport, CoreError> {
        let raw = io.read_all()?;
        Ok(recover_wal_bytes(&raw))
    }

    pub fn stats(&self) -> WalStats {
        WalStats {
            frames_written: self.frames_written.load(Ordering::Relaxed),
            sync_calls: self.sync_calls.load(Ordering::Relaxed),
            group_batches: self.group_batches.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct VecWal(StdMutex<Vec<u8>>);
    impl WalIo for VecWal {
        fn append(&self, bytes: &[u8]) -> Result<u64, IoError> {
            let mut v = self.0.lock().unwrap();
            v.extend_from_slice(bytes);
            Ok(v.len() as u64)
        }
        fn sync_data(&self) -> Result<(), IoError> {
            Ok(())
        }
        fn read_all(&self) -> Result<Vec<u8>, IoError> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn truncate_to(&self, new_len: u64) -> Result<(), IoError> {
            self.0.lock().unwrap().truncate(new_len as usize);
            Ok(())
        }
        fn len_bytes(&self) -> Result<u64, IoError> {
            Ok(self.0.lock().unwrap().len() as u64)
        }
    }

    #[test]
    fn wal_recovers_committed_batches_and_ignores_torn_tail() {
        let io = Arc::new(VecWal(StdMutex::new(Vec::new())));
        let wal = GroupCommitWal::new(io.clone(), DurabilityMode::GroupCommit, 0);
        wal.append_commit_batch(
            1,
            &[WalOp::Put {
                table: "t".into(),
                key: b"k1".to_vec(),
                value: b"v1".to_vec(),
            }],
        )
        .unwrap();
        wal.append_commit_batch(
            2,
            &[WalOp::Put {
                table: "t".into(),
                key: b"k2".to_vec(),
                value: b"v2".to_vec(),
            }],
        )
        .unwrap();

        // Append half of a 3rd frame to simulate power loss mid-write.
        let partial = encode_wal_frame(3, 3, WalFrameKind::TxCommitBatch, b"partial-corrupt-data");
        io.append(&partial[..partial.len() / 2]).unwrap();

        let report = GroupCommitWal::recover(io.as_ref()).unwrap();
        assert_eq!(report.batches.len(), 2);
        assert_eq!(report.max_lsn, 2);
        assert_eq!(report.max_commit_ts, 2);
        assert_eq!(report.truncated_tail_bytes, partial.len() / 2);
    }
}
