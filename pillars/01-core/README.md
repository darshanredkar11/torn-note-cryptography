# Pillar 1: Torn Note Core (`pillars/01-core`)

Single-use 4-anchor cryptographic capabilities combining:
1. **Hash-Native Default Profile (`~1–2 KB` COSE VP, sub-millisecond prove/verify):** BLAKE3 leaf secrets committed in a strict binary Merkle root `C_0`, bound directly to `(epoch_t, note_j, aud, nonce, channel_binding)` with zero elliptic curves beyond the holder `COSE_Sign1` envelope (`src/vc-envelope/src/hash_native.rs`).
2. **Optional `Plonky3` ZK Profile (`~122 KB` spend proof / `~467 KB` COSE VP, `128`-bit conjectured, blinded; [what it hides](docs/STARK_PRIVACY.md)):** `TornNoteRatchetAir` & $O(1)$ folded `EpochStepAir` / `SpendStepAir` over KoalaBear (`p = 2^31 - 2^24 + 1`) Poseidon2 + BLAKE3/SHAKE256 (`src/zk-stark/`), binding `C_0 -> S_t -> N_{t,j} -> eta` with hardware-bound `HardwareCounterEpochGate`.
3. **Bounded Self-Evicting Sliding-Window State (`[t - Δ, t + Δ]`) & Surgical Leaf Decoys:** Window-bounded nullifier & decoy buckets (`src/nullifier-registry/`), server-authoritative `LeafAddress` derivation (`GAP-002`), crash-safe `ShardWal` (`TNWL` with `note_epoch`), witnessed RFC 9942/9943 `TrustLog` (`XMSS-MT-SHA2-FORS-H16`, `2k > n + f`, `src/trust-log/`), and constant-time MAC oblivious relay (`src/oblivious-relay/`).

## Directory Layout

- [`src/`](src/) — Rust crates: `zk-stark`, `vc-envelope`, `nullifier-registry`, `trust-log`, `oblivious-relay`
- [`docs/`](docs/) — Core architecture, math reference, benchmarks, surgical decoy spec, release notes (`v0.1.0`–`v0.3.0`)
- [`whitepaper/WHITEPAPER.md`](whitepaper/WHITEPAPER.md) — Pillar 1 engineering whitepaper
- [`ieee-paper/IEEE_PAPER.md`](ieee-paper/IEEE_PAPER.md) — Formal IEEE-style paper manuscript
- [`proofs/`](proofs/) — Verified `v1.0.0` `evidence_bundle.json`, `stark_proof.json` (`128`-bit, blinded), `stark_metrics.json`, Lean axiom audit, and legacy `v0.1.0` Groth16 baseline
