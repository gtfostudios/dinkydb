//! `#![forbid(unsafe_code)]` BLAKE3 hashing, domain-separated page checksums (detecting bitrot
//! and misdirected writes), and second-preimage-resistant Merkle tree digest primitives.

/// Domain separator for leaf nodes (RFC 6962 style: prevents leaf/internal second-preimage attacks).
const MERKLE_LEAF_DOMAIN: &[u8] = b"gtfo-sec:merkle:leaf:v1\0";
/// Domain separator for internal branch nodes.
const MERKLE_BRANCH_DOMAIN: &[u8] = b"gtfo-sec:merkle:branch:v1\0";
/// Domain separator for storage page integrity tags binding `(page_id, epoch, payload)`.
const PAGE_TAG_DOMAIN: &[u8] = b"gtfo-sec:page-tag:v1\0";

/// Incremental streaming BLAKE3 hasher for large files and dump streams.
pub struct Blake3Hasher(blake3::Hasher);

impl Blake3Hasher {
    /// Creates a new streaming BLAKE3 hasher.
    #[inline]
    pub fn new() -> Self {
        Self(blake3::Hasher::new())
    }

    /// Absorbs a byte slice into the streaming digest.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finalizes and returns the 32-byte digest without consuming the hasher.
    #[inline]
    pub fn finalize_bytes(&self) -> [u8; 32] {
        *self.0.finalize().as_bytes()
    }

    /// Finalizes and returns the lowercase 64-char hex digest.
    #[inline]
    pub fn finalize_hex(&self) -> String {
        self.0.finalize().to_hex().to_string()
    }
}

impl Default for Blake3Hasher {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Computes a 32-byte BLAKE3 digest.
#[inline]
pub fn blake3_bytes(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Computes a lowercase 64-char hex BLAKE3 digest.
#[inline]
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Computes a 32-byte keyed BLAKE3 MAC.
#[inline]
pub fn blake3_keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// Derives a 32-byte subkey using BLAKE3's built-in KDF with a domain separation context string.
#[inline]
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, key_material)
}

/// Computes a 16-byte (128-bit) page integrity checksum binding `(page_id, epoch, payload)`.
///
/// Binding `page_id` and `epoch` catches both silent bitrot and **misdirected writes**
/// (where valid bytes for page A are accidentally written onto page B's disk offset).
#[inline]
pub fn blake3_page_checksum(page_id: u64, epoch: u64, payload: &[u8]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PAGE_TAG_DOMAIN);
    hasher.update(&page_id.to_le_bytes());
    hasher.update(&epoch.to_le_bytes());
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
    let full = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full.as_bytes()[..16]);
    out
}

/// Computes a domain-separated 32-byte Merkle leaf digest for a `(page_id, payload)` pair.
#[inline]
pub fn merkle_leaf_hash(page_id: u64, payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MERKLE_LEAF_DOMAIN);
    hasher.update(&page_id.to_le_bytes());
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Computes a domain-separated 32-byte Merkle internal node digest over child hashes.
#[inline]
pub fn merkle_branch_hash(children: &[[u8; 32]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MERKLE_BRANCH_DOMAIN);
    hasher.update(&(children.len() as u64).to_le_bytes());
    for child in children {
        hasher.update(child);
    }
    *hasher.finalize().as_bytes()
}

/// Computes a binary Merkle tree root over an ordered slice of 32-byte leaf hashes.
///
/// Returns an all-zero digest for an empty slice; single-leaf slices return that leaf hash directly.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    if leaves.len() == 1 {
        return leaves[0];
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            next.push(merkle_branch_hash(pair));
        }
        level = next;
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_checksum_detects_bitflip_and_misdirected_page_id() {
        let mut page = vec![0x5au8; 4096];
        let tag_a = blake3_page_checksum(10, 1, &page);
        let tag_misdirected = blake3_page_checksum(11, 1, &page);
        let tag_stale_epoch = blake3_page_checksum(10, 2, &page);
        assert_ne!(tag_a, tag_misdirected);
        assert_ne!(tag_a, tag_stale_epoch);

        page[2048] ^= 0x01;
        assert_ne!(tag_a, blake3_page_checksum(10, 1, &page));
    }

    #[test]
    fn merkle_root_is_deterministic_and_domain_separated() {
        let l0 = merkle_leaf_hash(0, b"alpha");
        let l1 = merkle_leaf_hash(1, b"beta");
        let l2 = merkle_leaf_hash(2, b"gamma");
        let r1 = merkle_root(&[l0, l1, l2]);
        let r2 = merkle_root(&[l0, l1, l2]);
        assert_eq!(r1, r2);
        assert_ne!(r1, merkle_root(&[l0, l2, l1]));
        // Leaf hash over concatenated child hashes must never collide with branch hash.
        let mut concat = Vec::with_capacity(64);
        concat.extend_from_slice(&l0);
        concat.extend_from_slice(&l1);
        assert_ne!(merkle_branch_hash(&[l0, l1]), merkle_leaf_hash(0, &concat));
    }
}
