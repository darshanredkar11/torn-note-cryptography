# Single-Use 4-Anchor Post-Quantum Capabilities & Bounded-Window Revocation

**Pillar 1 (`pillars/01-core`) · Version `1.0.0`**

## Abstract
Static bearer tokens and long-lived refresh credentials retain value long after exfiltration. Torn Note replaces replayable credentials with single-use 4-anchor capabilities backed by bounded self-evicting sliding-window state `[t - Δ, t + Δ]`. Clients may execute under either a **Hash-Native Default Profile** (`~1–2 KB` signed COSE presentation, microsecond prove/verify) or an optional **Zero-Knowledge `Plonky3` STARK Profile** (`130`-bit conjectured FRI soundness over KoalaBear Poseidon2, `8x` blowup, `42` queries, `4` PoW bits, constrained `note_j`, and `C_0`-bound `HardwareCounterEpochGate`). Compromised credentials are invalidated at single-leaf granularity (`SurgicalDecoyTable`) via server-derived `LeafAddress` checks executed prior to `NullifierRegistry` writes, avoiding collateral revocation of sibling sessions under the same batch commitment `C_0`.

## 1. The Four Anchors
1. **Root & Batch Commitment (`C_0`):** Anchored through `DelegationVc -> BatchManifestVc` chained from a witnessed `TrustLog` (`2k > n + f`, `XMSS-MT-SHA2-FORS-H16` post-quantum witness signatures).
2. **Bounded Window (`[t - Δ, t + Δ]`) & Quota (`t_max`, `max_k`):** Enforces epoch monotonicity, slides eviction forward at $O(\text{active window})$ heap, and prevents velocity breaches (`1 <= note_j <= max_k`).
3. **Channel-Bound Action & Nullifier (`eta`):** Binds `(aud, nonce, tls-exporter channel_binding)` into `tx_digest` and nullifier derivation (`derive_channel_nullifier_bytes` / `derive_hash_native_nullifier`).
4. **Authoritative Leaf Revocation (`LeafAddress`):** Verifies `(epoch_t, note_j)` cryptographically and checks `SurgicalDecoyTable` server-side before mutating persistent `ShardWal` state.

## 2. Profiles: Hash-Native Default vs. Plonky3 STARK Optional
- **Hash-Native (`hash_native.rs`):** Enrolls a compact Merkle root of `max_k` single-use leaf secrets; proves membership with `log2(max_k) * 32 B` Merkle path (`<= 2 KB` complete `AuthorizationVp` COSE bytes) with microsecond latency and zero elliptic curves inside the capability proof.
- **Plonky3 STARK (`zk-stark`):** Keeps `note_j` zero-knowledge inside `TornNoteRatchetAir` or $O(1)$ folded `EpochStepAir` + `SpendStepAir` (`KoalaBear` `Poseidon2`, `130`-bit conjectured FRI), isolating device epochs even under compromised forward states (`s0` erased at enrollment).
