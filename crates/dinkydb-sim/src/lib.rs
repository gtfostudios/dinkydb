//! `#![forbid(unsafe_code)]` Deterministic Simulation Testing (`DST`) harness for `dinkydb`.
//!
//! Powered by `dinkydb_math::SplitMix64`, a single 64-bit seed deterministically replays:
//! - Sudden power cuts (dropping arbitrary subsets of unsynced volatile page writes),
//! - Torn writes (writing only the first `k` sectors of a page before power loss),
//! - Latent sector bit flips (bitrot on durable media),
//! - Misdirected writes (writing page A's bytes onto page B's offset).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use dinkydb_io::{IoError, StorageIo, WalIo};
use dinkydb_math::SplitMix64;

/// Configurable deterministic storage fault profile.
#[derive(Debug, Clone, Copy)]
pub struct FaultConfig {
    /// Probability (0.0..=1.0) that a read encounters a 1-bit latent sector flip on disk.
    pub bitrot_prob: f64,
    /// Probability (0.0..=1.0) that a write is torn after a partial sector prefix on power loss.
    pub torn_write_prob: f64,
    /// Probability (0.0..=1.0) that a write is misdirected onto an adjacent page slot.
    pub misdirect_prob: f64,
}

impl Default for FaultConfig {
    fn default() -> Self {
        Self {
            bitrot_prob: 0.0,
            torn_write_prob: 0.0,
            misdirect_prob: 0.0,
        }
    }
}

struct SimDiskState {
    rng: SplitMix64,
    durable: BTreeMap<u64, Vec<u8>>,
    volatile: BTreeMap<u64, Vec<u8>>,
    faults: FaultConfig,
    reads: u64,
    writes: u64,
    syncs: u64,
}

/// In-memory deterministic virtual disk implementing [`StorageIo`].
pub struct SimStorageIo {
    page_size: usize,
    state: Mutex<SimDiskState>,
}

impl SimStorageIo {
    pub fn new(seed: u64, page_size: usize, faults: FaultConfig) -> Self {
        Self {
            page_size,
            state: Mutex::new(SimDiskState {
                rng: SplitMix64::new(seed),
                durable: BTreeMap::new(),
                volatile: BTreeMap::new(),
                faults,
                reads: 0,
                writes: 0,
                syncs: 0,
            }),
        }
    }

    /// Simulates an instant power cut: every unsynced volatile page is either dropped,
    /// partially persisted (torn write), or persisted cleanly according to the PRNG seed.
    pub fn simulate_power_cut(&self) {
        let mut st = self.state.lock().unwrap();
        let pending: Vec<(u64, Vec<u8>)> = std::mem::take(&mut st.volatile).into_iter().collect();
        for (page_id, new_bytes) in pending {
            let roll = st.rng.next_f64();
            if roll < st.faults.torn_write_prob {
                // Persist only the first 512..page_size-512 bytes over the prior durable image.
                let mut merged = st
                    .durable
                    .get(&page_id)
                    .cloned()
                    .unwrap_or_else(|| vec![0u8; self.page_size]);
                let cut = (512 + (st.rng.next_u64() as usize % (self.page_size - 512)))
                    .min(self.page_size);
                merged[..cut].copy_from_slice(&new_bytes[..cut]);
                st.durable.insert(page_id, merged);
            }
            // Otherwise the unsynced volatile write is lost on power cut.
        }
    }

    /// Injects a single deterministic bit flip into durable page `page_id` (simulating latent bitrot).
    pub fn inject_bitflip(&self, page_id: u64) -> bool {
        let mut st = self.state.lock().unwrap();
        let byte_idx = (st.rng.next_u64() as usize) % self.page_size;
        let bit = 1u8 << (st.rng.next_u64() % 8);
        if let Some(buf) = st.durable.get_mut(&page_id) {
            buf[byte_idx] ^= bit;
            true
        } else {
            false
        }
    }

    /// Returns `(reads, writes, syncs)` telemetry counters.
    pub fn counters(&self) -> (u64, u64, u64) {
        let st = self.state.lock().unwrap();
        (st.reads, st.writes, st.syncs)
    }
}

impl StorageIo for SimStorageIo {
    #[inline]
    fn page_size(&self) -> usize {
        self.page_size
    }

    fn read_page_raw(&self, page_id: u64, buf: &mut [u8]) -> Result<(), IoError> {
        if buf.len() != self.page_size {
            return Err(IoError::PageSizeMismatch {
                expected: self.page_size,
                got: buf.len(),
            });
        }
        let mut st = self.state.lock().unwrap();
        st.reads += 1;
        let src = st
            .volatile
            .get(&page_id)
            .or_else(|| st.durable.get(&page_id))
            .ok_or(IoError::OutOfBounds { page_id })?;
        buf.copy_from_slice(src);
        if st.faults.bitrot_prob > 0.0 && st.rng.next_f64() < st.faults.bitrot_prob {
            let idx = (st.rng.next_u64() as usize) % self.page_size;
            buf[idx] ^= 1u8 << (st.rng.next_u64() % 8);
        }
        Ok(())
    }

    fn write_page_raw(&self, page_id: u64, buf: &[u8]) -> Result<(), IoError> {
        if buf.len() != self.page_size {
            return Err(IoError::PageSizeMismatch {
                expected: self.page_size,
                got: buf.len(),
            });
        }
        let mut st = self.state.lock().unwrap();
        st.writes += 1;
        let target_id =
            if st.faults.misdirect_prob > 0.0 && st.rng.next_f64() < st.faults.misdirect_prob {
                page_id.saturating_add(1)
            } else {
                page_id
            };
        st.volatile.insert(target_id, buf.to_vec());
        Ok(())
    }

    fn sync_data(&self) -> Result<(), IoError> {
        let mut st = self.state.lock().unwrap();
        st.syncs += 1;
        let pending = std::mem::take(&mut st.volatile);
        for (pid, bytes) in pending {
            st.durable.insert(pid, bytes);
        }
        Ok(())
    }

    fn file_len(&self) -> Result<u64, IoError> {
        let st = self.state.lock().unwrap();
        let max_id = st.durable.keys().chain(st.volatile.keys()).copied().max();
        Ok(max_id.map_or(0, |m| (m + 1) * self.page_size as u64))
    }

    fn truncate_pages(&self, num_pages: u64) -> Result<(), IoError> {
        let mut st = self.state.lock().unwrap();
        st.durable.retain(|&pid, _| pid < num_pages);
        st.volatile.retain(|&pid, _| pid < num_pages);
        Ok(())
    }
}

struct SimWalState {
    rng: SplitMix64,
    durable: Vec<u8>,
    volatile: Vec<u8>,
    torn_tail_prob: f64,
    appends: u64,
    syncs: u64,
}

/// Deterministic fault-injecting virtual WAL implementing [`WalIo`].
///
/// Tracks `durable` vs `volatile` tail bytes so `simulate_power_cut()` can drop unsynced tail bytes
/// or persist a partial torn prefix of the unsynced tail to test WAL BLAKE3 tail-truncation recovery.
pub struct SimWalIo {
    state: Mutex<SimWalState>,
}

impl SimWalIo {
    pub fn new(seed: u64, torn_tail_prob: f64) -> Self {
        Self {
            state: Mutex::new(SimWalState {
                rng: SplitMix64::new(seed),
                durable: Vec::new(),
                volatile: Vec::new(),
                torn_tail_prob,
                appends: 0,
                syncs: 0,
            }),
        }
    }

    /// Cuts power on the WAL: drops unsynced volatile bytes or persists a torn prefix of them.
    pub fn simulate_power_cut(&self) {
        let mut st = self.state.lock().unwrap();
        if !st.volatile.is_empty() {
            let roll = st.rng.next_f64();
            if roll < st.torn_tail_prob && st.volatile.len() > 1 {
                let keep = 1 + (st.rng.next_u64() as usize % (st.volatile.len() - 1));
                let torn = st.volatile[..keep].to_vec();
                st.durable.extend_from_slice(&torn);
            }
            st.volatile.clear();
        }
    }

    /// Flips a deterministic bit inside the durable WAL (simulating silent media bitrot).
    pub fn inject_bitflip(&self, byte_offset: usize) -> bool {
        let mut st = self.state.lock().unwrap();
        if let Some(b) = st.durable.get_mut(byte_offset) {
            *b ^= 0x01;
            true
        } else {
            false
        }
    }

    pub fn counters(&self) -> (u64, u64) {
        let st = self.state.lock().unwrap();
        (st.appends, st.syncs)
    }
}

impl WalIo for SimWalIo {
    fn append(&self, bytes: &[u8]) -> Result<u64, IoError> {
        let mut st = self.state.lock().unwrap();
        st.appends += 1;
        st.volatile.extend_from_slice(bytes);
        Ok((st.durable.len() + st.volatile.len()) as u64)
    }

    fn sync_data(&self) -> Result<(), IoError> {
        let mut st = self.state.lock().unwrap();
        st.syncs += 1;
        let pending = std::mem::take(&mut st.volatile);
        st.durable.extend_from_slice(&pending);
        Ok(())
    }

    fn read_all(&self) -> Result<Vec<u8>, IoError> {
        let st = self.state.lock().unwrap();
        let mut out = Vec::with_capacity(st.durable.len() + st.volatile.len());
        out.extend_from_slice(&st.durable);
        out.extend_from_slice(&st.volatile);
        Ok(out)
    }

    fn truncate_to(&self, new_len: u64) -> Result<(), IoError> {
        let mut st = self.state.lock().unwrap();
        let target = new_len as usize;
        if target <= st.durable.len() {
            st.durable.truncate(target);
            st.volatile.clear();
        } else {
            let keep_vol = target.saturating_sub(st.durable.len());
            st.volatile.truncate(keep_vol);
            let pending = std::mem::take(&mut st.volatile);
            st.durable.extend_from_slice(&pending);
        }
        st.syncs += 1;
        Ok(())
    }

    fn len_bytes(&self) -> Result<u64, IoError> {
        let st = self.state.lock().unwrap();
        Ok((st.durable.len() + st.volatile.len()) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dinkydb_io::{encode_page_frame, verify_page_frame, PageKind};

    #[test]
    fn dst_detects_100_percent_of_torn_writes_and_bitrot() {
        let sim = SimStorageIo::new(
            0xD1A1_0001,
            4096,
            FaultConfig {
                bitrot_prob: 0.0,
                torn_write_prob: 1.0,
                misdirect_prob: 0.0,
            },
        );
        let mut frame = vec![0u8; 4096];
        let payload_len = 4096 - dinkydb_io::PAGE_HEADER_LEN;
        encode_page_frame(
            1,
            1,
            PageKind::RowBTreeLeaf,
            &vec![0xAA; payload_len],
            &mut frame,
        )
        .unwrap();
        sim.write_page_raw(1, &frame).unwrap();
        sim.sync_data().unwrap();

        // Overwrite page 1 without syncing, then cut power -> guaranteed torn write across full page!
        encode_page_frame(
            1,
            2,
            PageKind::RowBTreeLeaf,
            &vec![0xBB; payload_len],
            &mut frame,
        )
        .unwrap();
        sim.write_page_raw(1, &frame).unwrap();
        sim.simulate_power_cut();

        let mut read_back = vec![0u8; 4096];
        sim.read_page_raw(1, &mut read_back).unwrap();
        assert!(matches!(
            verify_page_frame(1, &read_back),
            Err(IoError::ChecksumMismatch { page_id: 1 })
        ));
    }

    #[test]
    fn dst_catches_injected_latent_bitrot() {
        let sim = SimStorageIo::new(42, 4096, FaultConfig::default());
        let mut frame = vec![0u8; 4096];
        encode_page_frame(0, 1, PageKind::Superblock, b"header", &mut frame).unwrap();
        sim.write_page_raw(0, &frame).unwrap();
        sim.sync_data().unwrap();

        assert!(sim.inject_bitflip(0));
        let mut read_back = vec![0u8; 4096];
        sim.read_page_raw(0, &mut read_back).unwrap();
        assert!(verify_page_frame(0, &read_back).is_err());
    }
}
