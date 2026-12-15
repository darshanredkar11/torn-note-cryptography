# BN254 & BabyJubjub Deprecation Advisory (`v0.1.0` -> `v0.2.0`)

**Status:** Superseded in `v0.2.0` (`torn-note-zk-stark` + `SignatureSuite::HybridPq`)  
**Affected Artifacts:** [`zk/circuit/TornNote.circom`](../../../zk/circuit/TornNote.circom), [`zk/reference.js`](../../../zk/reference.js), [`proofs/groth16_proof.json`](../../../proofs/groth16_proof.json)  
**Retained Baseline Role:** Preserved strictly for historical differential benchmarking against `v0.1.0` (`docs/releases/v0.1.0/`)

---

## 1. Summary of Security Advisory

Starting with **`torn-note-cryptography v0.2.0`**, BN254 pairing-based Groth16 proofs and BabyJubjub elliptic-curve leaf key derivation (`sG = X + Z_A + Z_B`) are **deprecated for production post-quantum roadmaps**. Both primitives remain functional behind the legacy `v0.1.0` Circom/Node harness for regression comparison, while all `v0.2.0` settlement paths transition to **curve-free** primitives:

1. **Zero-Curve Key & Nullifier Derivation (`torn-note-zk-stark`):** Replaces BabyJubjub scalar multiplication with symmetric Poseidon2 hash key derivation over the 64-bit Goldilocks field ($p = 2^{64} - 2^{32} + 1$) and a transparent SHA-256 Merkle-IOP FRI-STARK proof.
2. **Hybrid Post-Quantum Authentication (`SignatureSuite::HybridPq`):** Augments Ed25519 signatures on Tier 0 `DelegationCert`, Tier 1 `BatchManifest`, `RevocationEvent`, `SpendBatchAnchor`, witness checkpoints, and `SpendReceipt` responses with stateless hash-based SLH-DSA-SHA2-FORS signatures ([`rust/trust-log/src/pqc.rs`](../../../rust/trust-log/src/pqc.rs)), eliminating single-assumption discrete-logarithm forgery risk.

---

## 2. Technical Rationale

```mermaid
flowchart LR
    subgraph V1["v0.1.0 Classical Pairing Stack (Deprecated)"]
        A1["BN254 Pairing + Groth16 Trusted Setup (pot15)"]
        A2["BabyJubjub Curve (sG = X + Z_A + Z_B)"]
        A3["Ed25519-Only Outer Signatures"]
        A4["Vulnerability: Trusted Setup + Shor Discrete Log + BN254 Bit-Security Margin"]
        A1 & A2 & A3 --> A4
    end

    subgraph V2["v0.2.0 Curve-Free PQC Stack (Current)"]
        B1["Goldilocks Field p = 2^64 - 2^32 + 1 (0 Curves)"]
        B2["Poseidon2 Key Derivation + Hash-Based FRI-STARK"]
        B3["SignatureSuite::HybridPq (Ed25519 + SLH-DSA-SHA2-FORS)"]
        B4["No Trusted Setup + Collision-Resistant Hash Security Only"]
        B1 & B2 & B3 --> B4
    end
```

1. **Classical Bit-Security & Algebraic Margin on BN254:** Following extended tower number field sieve (exTNFS) refinements and the December 2026 ecosystem advisory on 254-bit Barreto-Naehrig curves, BN254 no longer provides comfortable 128-bit classical headroom for long-lived institutional tokenization roots.
2. **Quantum Shor Exposure on Discrete Logs:** BabyJubjub leaf key derivation, BN254 pairings, and classical Ed25519 signatures all rely on hidden-subgroup problems vulnerable to a fault-tolerant quantum computer running Shor's algorithm.
3. **Trusted Setup Operational Risk:** Groth16 requires circuit-specific Phase 2 ceremony transcripts (`pot15` + `zkey`) whose toxic-waste compromise allows undetectable proof forgery; STARK FRI over Goldilocks is 100% transparent.

---

## 3. Migration Matrix (`v0.1.0` -> `v0.2.0`)

| Component | `v0.1.0` Primitive (Historical) | `v0.2.0` Replacement (Production) | Formal Lean 4 Coverage |
| :--- | :--- | :--- | :--- |
| **Note Key Derivation** | BabyJubjub $K_N = sG$ | `derive_note_key` via Goldilocks Poseidon2 | [`CurveFreeZKRelation.lean`](../../../lean/TornNoteFormal/CurveFreeZKRelation.lean) |
| **Zero-Knowledge Proof** | Circom 2.2.3 Groth16 (BN254) | `torn-note-zk-stark` (16-query FRI Merkle-IOP) | [`CurveFreeZKRelation.lean`](../../../lean/TornNoteFormal/CurveFreeZKRelation.lean) |
| **Prove / Verify Latency** | `1,214.333 ms` prove / `11.45 ms` warm verify | **`2.736 ms` prove / `0.601 ms` verify** (STARK `63,978 B`) | Measured in `generate_and_verify_proofs --v2-stark` |
| **Credential & Quorum Sigs** | `SignatureSuite::ClassicalEd25519` | `SignatureSuite::HybridPq` (`Ed25519 + SLH-DSA-SHA2-FORS`) | `TrustLog.lean`, `rust/trust-log/src/pqc.rs` |
| **Backward Compatibility** | Supported via `SpendProofV2::LegacyCore` | Default `SpendProofV2::CurveFreeStark` | [`rust/vc-envelope/src/cose_vcdm.rs`](../../../rust/vc-envelope/src/cose_vcdm.rs) |

See [`docs/releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md`](../v0.2.0/RELEASE_SPEC_AND_MIGRATION.md) for wire schemas and upgrade steps.
