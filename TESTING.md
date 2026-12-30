# Testing & Verification Strategy

`dinkydb` treats **Deterministic Simulation Testing (DST)** as a first-class engineering gate from commit 1.

## Layers
1. **Deterministic Fault Injection (`dinkydb-sim`):** Every storage, WAL, MVCC, and compaction path runs over `SimStorageIo` with a seeded `SplitMix64` PRNG injecting:
   - Sudden power cuts dropping unsynced dirty pages,
   - Partial-sector torn writes,
   - Latent durable bit flips (bitrot),
   - Misdirected page writes.
2. **Central Primitive Unit & Property Tests:**
   - `gtfo-math` (`sketch`, `filters`, `learned`): zero-false-negative proofs for `BinaryFuse8`, `GrafiteFilter`, `MementoFilter`; exact lookup proofs for `RadixSpline` & `PgmIndex`; HLL/Count-Min accuracy bounds.
   - `gtfo-sec` (`blake3`, `aead`): misdirected-write & single-bit tamper rejection; domain-separated Merkle trees; AAD mismatch rejection.
   - `sqwsh` (`columnar`): bit-exact IEEE-754 roundtrip for `ALP`/`ALPRD` (including `-0.0`, `NaN`, `±inf`); exact `FastLanes`/`LeCo`/`FSST+`/`DICT-FSST`/`Roaring` roundtrips & compressed-domain `LIKE` parity.
3. **Static Safety, Clean-Room Naming & Secret Hygiene:**
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `dobber dir --no-banner .` (fallback: `gitleaks detect --no-git`)

## Commands
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --release --bin phase0-baseline
```
