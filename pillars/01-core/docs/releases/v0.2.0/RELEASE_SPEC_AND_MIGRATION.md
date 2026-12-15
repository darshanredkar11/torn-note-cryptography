# Torn Note `v0.2.0`: Release Specification & Post-Quantum Migration Guide

**Release Date:** 2026-12-09  
**Pillars:** (1) Curve-Free Post-Quantum Migration (`torn-note-zk-stark` + `SignatureSuite::HybridPq`), and (2) Active-Breach Impact Nullification ("Let the Attacker Attack")  
**Formal Verification:** 9 Lean 4 modules in [`lean/TornNoteFormal/`](../../../lean/TornNoteFormal/), `0 sorry`, [`proofs/lean_axiom_audit.txt`](../../../proofs/lean_axiom_audit.txt)

---

## 1. Architectural Delta (`v0.1.0` -> `v0.2.0`)

```mermaid
flowchart TB
    subgraph Legacy["v0.1.0 Classical Pairing Baseline (Retired)"]
        L1["BabyJubjub Curve (sG = X + Z_A + Z_B)"]
        L2["BN254 Groth16 (Trusted Setup pot15)"]
        L3["Ed25519-Only Outer Signatures"]
        L4["In-Memory Nullifier Shards"]
    end

    subgraph V2["v0.2.0 Curve-Free PQC & Active Nullification"]
        N1["Goldilocks Field p = 2^64 - 2^32 + 1\n+ Poseidon2 Symmetric Key Derivation (0 Curves)"]
        N2["Hash-Based FRI Merkle-IOP STARK\n(torn-note-zk-stark, No Trusted Setup)"]
        N3["SignatureSuite::HybridPq\n(Ed25519 + SLH-DSA-SHA2-FORS)"]
        N4["Tripwire Decoys + Velocity Breakers\n+ BlindRelay + SHA-256 Shard WAL"]
    end

    L1 -->|"Replaced by"| N1
    L2 -->|"Replaced by"| N2
    L3 -->|"Upgraded to"| N3
    L4 -->|"Hardened with"| N4
```

---

## 2. Pillar 1: Curve-Free Post-Quantum Migration

### 2.1 Goldilocks + Poseidon2 Symmetric Note Key Derivation (`torn-note-zk-stark`)

Instead of BabyJubjub scalar multiplication ($sG = X + Z_A + Z_B$), `v0.2.0` uses a 4-limb encoding in the 64-bit Goldilocks prime field:
$$p = 2^{64} - 2^{32} + 1 = \texttt{0xFFFFFFFF00000001}$$

Each 256-bit logical secret or identifier is represented as four canonical limbs $(a_0, a_1, a_2, a_3) \in [0, p)^4$:
- **Note Key Derivation:** $K_N = \mathsf{derive\_note\_key}(x, z_A, z_B, \text{noteId}, \text{batch\_id})$ via an 8-wide Goldilocks Poseidon2 sponge (`poseidon2_permute` / `poseidon2_hash`).
- **Leaf Commitment:** $\mathsf{hash\_leaf\_pq}(K_N, \text{noteId}, \text{salt}, \text{is\_tripwire})$ commits spendable leaves ($\text{is\_tripwire} = 0$) and indistinguishable tripwire decoy leaves ($\text{is\_tripwire} = 1$) inside the same Merkle tree.
- **Scoped Nullifier:** $\eta = \mathsf{derive\_nullifier\_pq}(K_N, \text{noteId}, \text{batch\_id})$, invariant across transaction retries (`same_note_distinct_tx_same_nullifier_pq`) while preventing cross-batch replay.
- **Canonical Limb Guard:** Out-of-range limbs ($\ge p$) are rejected in both Lean 4 (`GoldilocksVec4.valid`) and Rust (`prove_spend` / `verify_spend`), preventing modular wrap-around aliasing.

### 2.2 Hash-Based FRI / Merkle-IOP STARK (`rust/zk-stark/`)

`torn-note-zk-stark` implements a transparent proof system over Goldilocks + SHA-256 Merkle-IOP FRI commitments:
- **Zero Elliptic Curves:** Zero BN254, zero BabyJubjub, zero pairings, and zero circuit-specific trusted setups (`elliptic_curves: 0`).
- **Enforced Relations:** Proves (1) non-zero canonical split secrets $(x, z_A, z_B)$, (2) $\text{is\_tripwire} = 0$, (3) Poseidon2 key & nullifier derivation, (4) SHA-256 Merkle membership against public `merkle_root`, and (5) `tx_digest` binding over public `[merkle_root, batch_id, nullifier, message_hash]`.
- **Verifier Dispatch (`SpendProofV2::CurveFreeStark`):** Integrated directly into `verify_and_spend_vp` in [`rust/vc-envelope/src/cose_vcdm.rs`](../../../rust/vc-envelope/src/cose_vcdm.rs).

### 2.3 Hybrid Post-Quantum Signatures (`SignatureSuite::HybridPq`)

[`rust/trust-log/src/pqc.rs`](../../../rust/trust-log/src/pqc.rs) introduces `SignatureSuite::HybridPq`, pairing classical **Ed25519** with stateless hash-based **SLH-DSA-SHA2-FORS** ($k = 32$ trees, height $a = 4$, 16 leaves/tree, domain-separated with `TORN-PQC/slh-*/v2\0`). Both classical and PQ checks must succeed on:
- Tier 0 `DelegationCert` & `RevocationEvent`
- Tier 1 `BatchManifest`
- Witness pool `WitnessCosignature` checkpoints (`2k > n + f`)
- Deterministic shard `SpendReceipt` & `SpendBatchAnchor`

An adversary equipped with Shor's algorithm to forge `ed25519_sig` still fails verification (`InvalidPqSignature`), and vice versa (`InvalidClassicalSignature`).

---

## 3. Pillar 2: Active-Breach Impact Nullification Controls

| Control | Module / Crate | Trigger Condition | Cryptographic Response |
| :--- | :--- | :--- | :--- |
| **Tripwire Decoy Leaves** | [`rust/trust-log/src/policy.rs`](../../../rust/trust-log/src/policy.rs), [`rust/nullifier-registry/src/registry.rs`](../../../rust/nullifier-registry/src/registry.rs) | Any spend matching a committed `tripwire_commitment` | Atomically marks `batch_id` as `BATCH_REVOKED` across shards, emits `RevocationEvent` into `TrustLog`, returns `RegistryError::TripwireTriggeredBatchRevoked` |
| **Velocity Circuit Breakers** | [`rust/trust-log/src/policy.rs`](../../../rust/trust-log/src/policy.rs) (`VelocityPolicyConfig`) | Burst issuance $> \text{max\_notes\_per\_window}$ inside `window_epochs`, or cooldown inside `quarantine_epochs` | Rejects batch registration with `PolicyError::VelocityCircuitBreakerTripped` or `QuarantineCooldownActive` |
| **Zero-Trust Oblivious Relay** | [`rust/oblivious-relay/`](../../../rust/oblivious-relay/) (`BlindRelay`, `FactorDevice`) | Relay attempts plaintext snooping or coordinator alters `CanonicalTxPreview` | `BlindRelay` routes MAC-authenticated ciphertexts only; `FactorDevice::review_and_sign` rejects mismatched fields pre-spend (`BlindSigningMismatch`) |
| **Crash-Safe Persistent Shard WAL** | [`rust/nullifier-registry/src/wal.rs`](../../../rust/nullifier-registry/src/wal.rs) (`ShardWal`) | Sudden process crash mid-write or corrupted WAL frame on disk | `TNWL` framed CBOR + SHA-256 checksums + `sync_data()`; truncates incomplete crash tail cleanly while failing closed on mid-file corruption |

---

## 4. Migration Checklist (`v0.1.0` -> `v0.2.0`)

1. Switch spend proof payloads from legacy `CoreSpendProof` / Groth16 to `SpendProofV2::CurveFreeStark` ([`rust/vc-envelope/src/cose_vcdm.rs`](../../../rust/vc-envelope/src/cose_vcdm.rs)).
2. Issue Tier 0–2 credentials and witness pools using `HybridKeypair` with `SignatureSuite::HybridPq`.
3. Configure `VelocityPolicyConfig` on `TrustLog` before delegating production batches, and embed non-empty `tripwire_commitments` inside every `BatchManifest`.
4. Open shard storage via `NullifierRegistry::open_with_wal_dir(dir, domain, keypairs)` so consumed nullifiers and tripwire batch revocations persist across restarts.
