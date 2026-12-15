# Torn Note: Core Architecture & Zero-Utility Security Philosophy

**Core Thesis:** *Assume the attacker already breached your host, scraped process RAM, hijacked your coordinator relay, and compromised a delegated KMS. Under Torn Note, those breaches still produce mathematically worthless garbage.*

---

## 1. Visual Intuition: Why Bearer Tokens Fail & How Torn Note Cuts Them in Half

In conventional IAM, OAuth, API-key, or single-key wallet systems, **possession equals infinite authority**: if malware scrapes one memory buffer or one bearer token, it can authorize an arbitrary recipient, drain an arbitrary amount, and replay until an out-of-band alert revokes it.

Torn Note replaces ambient bearer authority with a **physical torn paper note** reinforced by transparency logs and linearizable sharded nullifiers:

![Torn Note Physical Split-Custody Model](../images/torn-note-physical-model.svg)

Every unit of authority is **split across four non-interchangeable defenses**:

```mermaid
flowchart TB
    subgraph Split["1. Split Custody Across 3 Independent Boundaries"]
        M["Master Identity (Device 1 / WebAuthn / HSM)"]
        A["Half A_i (Device 2 / Browser / Mobile)"]
        B["Half B_i (Device 3 / Hardware / Server Share)"]
    end

    subgraph Bind["2. No Blind Signing"]
        TX["Canonical Transaction Envelope\n(Recipient + Amount + Nonce + Batch + Note Index)"]
        M -->|Verify Plaintext| TX
        A -->|Verify Plaintext| TX
        B -->|Verify Plaintext| TX
    end

    subgraph Log["3. Witnessed Chain of Trust (IETF SCITT RFC 9942 / 9943)"]
        ROOT["Tier 0 Root HSM"] -->|"DelegationCert (Max Notes + Batch Quota + Velocity)"| TL["Append-Only TrustLog"]
        TL <-->|"2k > n + f Anti-Equivocation"| WIT["Byzantine Witness Quorum"]
    end

    subgraph Shard["4. Linearizable Spend & Active Nullification"]
        TX --> STARK["Curve-Free Goldilocks STARK Proof + Nullifier eta"]
        STARK --> NR["Shard u32_be(eta[0..4]) mod M\nAtomic INSERT IF NOT EXISTS (commitCount <= 1)"]
        NR -->|"Tripwire Decoy Hit"| KILL["Atomic BATCH_REVOKED Across All Shards"]
    end
```

---

## 2. The Five Principles of "Let the Attacker Attack" (Zero-Utility Compromise)

1. **Strict-Subset Keys Have Zero Spend Utility:** Stealing `master`, stealing `Half A`, stealing `Half B`, or even stealing *any two of the three* yields zero spend capability (`strict_subset_insufficiency`). Even if an attacker controls `master` and invents synthetic `(A', B')` keypairs, the verifier rejects any note not committed inside a witnessed Merkle root (`no_out_of_inventory_fabrication`).
2. **Post-Spend Key Death:** Each `(A_i, B_i)` pair signs at most **one** canonical transaction before its nullifier $\eta$ permanently flips `commitCount = 1` (`reachable_store_invariant`). Exfiltrating process memory during or after authorization yields **dead credentials** that fail immediately with `409 DoubleSpendConflict`—and single-use signatures eliminate multi-signature nonce-leakage attacks.
3. **No Blind Signing (`CanonicalTxPreview`):** Every participating device parses and displays the same canonical length-prefixed envelope (`encodeTuple`). Even if an attacker completely takes over the coordinator relay (`BlindRelay`), altering a single byte of recipient or amount shifts `tx_digest` and invalidates signatures from the uncompromised devices.
4. **Trapdoors & Velocity Breakers Contain Delegated KMS Breaches:** If an issuer KMS key is compromised, RFC 9943 sliding-window caps (`VelocityPolicyConfig`) + strict `batch_seq < max_batches` enforcement prevent unbounded minting (`delegation_quota_invariant`, `velocity_bound_invariant`). Meanwhile, indistinguishable **tripwire decoy leaves** committed in batches instantly trigger `BATCH_REVOKED` (`tripwire_spend_revokes_batch`) if a scraped memory buffer is indiscriminately replayed.
5. **Linearizable Single-Spend Without Global Blockchain Consensus:** Instead of forcing every node to run a global smart-contract VM, Torn Note splits history into an immutable append-only transparency log (`TrustLog` + static C2SP Merkle tiles) and per-nullifier single-key consensus (`shard_id = u32_be(eta[0..4]) % M`).

---

## 3. End-to-End 4-Tier Architecture (`v0.2.0`)

```mermaid
flowchart LR
    HSM["Tier 0: Root HSM\n(HybridPq / offline)"] -->|"DelegationCert + RevocationEvent"| TL["Tier 1/2: TrustLog\n(RFC 9943 Quotas + Velocity)"]
    ISS["Tier 1: Delegated Issuer"] -->|"BatchManifest + Tripwire Commitments"| TL
    TL <-->|"C2SP add-checkpoint (2k > n + f)"| WIT["Witness Pool\n(n=4, k=3, f=1)"]
    TL -->|"Static C2SP Tiles"| CDN["Edge CDN / S3\n(O(log N) Offline Proofs)"]
    TL -->|"RFC 9942 COSE Receipt\n(vds=395, vdp=396)"| ISS
    ISS -->|"DelegationVc + BatchManifestVc"| W["Holder / Multi-Device Wallet"]
    M["Master"] & A["Half A_i"] & B["Half B_i"] -->|"BlindRelay (Encrypted) -> No Blind Signing"| W
    W -->|"OpenID4VP AuthorizationVp\n+ Curve-Free Goldilocks STARK"| VER["Stateless Verifier"]
    CDN -.->|"Offline Tile + Revocation Audit"| VER
    VER -->|"Shard u32_be(eta[0..4]) % M"| SH["Sharded Nullifier Registry\n(Checkpointed SHA-256 WAL)"]
    SH -->|"SpendBatchAnchor"| TL
```

---

## 4. Machine-Checked Formal Guarantees (Lean 4 `v4.36.0`)

All protocol invariants are mechanically checked with zero `sorry` placeholders across **9 Lean 4 modules** ([`proofs/lean_axiom_audit.txt`](../../proofs/lean_axiom_audit.txt)):

| Layer | Lean 4 Module | Key Proven Theorem | Real-World Bug Prevented |
| :--- | :--- | :--- | :--- |
| **Serialization & Merkle** | [`Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | `encodeTuple_injective`, `odd_leaf_duplication_root_collision` | Boundary splicing & trailing odd-leaf root malleability |
| **Split Custody** | [`Authorization.lean`](../../lean/TornNoteFormal/Authorization.lean) | `strict_subset_insufficiency`, `no_out_of_inventory_fabrication` | Partial host compromise & rogue note fabrication |
| **Spend State** | [`SpendStateMachine.lean`](../../lean/TornNoteFormal/SpendStateMachine.lean) | `reachable_store_invariant` (`commitCount <= 1`) | Concurrent race double-spend & post-spend replay |
| **Classical ZK (v0.1)** | [`ZKRelation.lean`](../../lean/TornNoteFormal/ZKRelation.lean) | `nullifier_uniquely_binds_note_secrets`, `circom_rejects_zero_scalar` | Zero-scalar `s = 0` soundness gap & cross-batch replay |
| **Threshold Custody** | [`ShamirGF256.lean`](../../lean/TornNoteFormal/ShamirGF256.lean) | `shamir_two_of_three_perfect_secrecy`, `admitAll_sound` | Sub-threshold leakage & Sybil share injection |
| **Transparency Log** | [`TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | `witness_quorum_anti_equivocation`, `delegation_quota_invariant` | $2k > n$ split-view vulnerability & over-issuance |
| **Curve-Free PQ ZK (v0.2)** | [`CurveFreeZKRelation.lean`](../../lean/TornNoteFormal/CurveFreeZKRelation.lean) | `same_note_distinct_tx_same_nullifier_pq`, `curve_free_relation_rejects_tripwire` | 64-bit Goldilocks limb aliasing & BN254/BabyJubjub quantum risk |
| **Tripwire Kill-Switch (v0.2)** | [`TripwireRevocation.lean`](../../lean/TornNoteFormal/TripwireRevocation.lean) | `tripwire_spend_revokes_batch`, `revoked_batch_blocks_all_future_spends` | Mass replay of exfiltrated batch memory dumps |
| **Velocity Limiter (v0.2)** | [`VelocityPolicy.lean`](../../lean/TornNoteFormal/VelocityPolicy.lean) | `velocity_bound_invariant`, `unbounded_epoch_burst_breaks_velocity` | Delegated KMS burst draining prior to revocation |

For full algebraic definitions, byte layouts, and cross-runtime APIs, see [`MATHEMATICAL_OPERABILITY_REFERENCE.md`](MATHEMATICAL_OPERABILITY_REFERENCE.md). For industry problem breakdowns and cloud deployment topologies, see [`BUSINESS_USE_CASES_AND_DEPLOYMENT.md`](BUSINESS_USE_CASES_AND_DEPLOYMENT.md).
