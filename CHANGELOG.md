# Changelog

All notable milestones for `torn-note-cryptography` are documented in this file.

## [v0.2.0] - 2026-12-09

### Curve-Free Post-Quantum Migration (PQC)
- **Retired BN254 & BabyJubjub Dependencies (`docs/releases/v0.1.0/BN254_DEPRECATION_ADVISORY.md`):** Documented the classical/quantum security deprecation of BN254 pairings and BabyJubjub elliptic-curve spend proofs; preserved `v0.1.0` Groth16 circuit/reference purely as an opt-in differential benchmark baseline.
- **`torn-note-zk-stark` (`rust/zk-stark/`):** Implemented a curve-free 64-bit Goldilocks ($p = 2^{64} - 2^{32} + 1$) + 8-wide Poseidon2 arithmetic engine and hash-based FRI / Merkle-IOP STARK prover & verifier with zero elliptic curves, rejecting out-of-range limb aliases, tripwire leaves, wrong `batch_id`, and tampered FRI openings.
- **Hybrid Post-Quantum Signatures (`rust/trust-log/src/pqc.rs`):** Added `SignatureSuite::HybridPq` pairing Ed25519 with stateless hash-based SLH-DSA-SHA2-FORS (`PqSigningKey` / `PqPublicKey` / `PqSignature`) across `DelegationCert`, `BatchManifest`, `RevocationEvent`, `SpendBatchAnchor`, witness checkpoints, and `SpendReceipt`s, plus STARK integration (`SpendProofV2::CurveFreeStark`) in `rust/vc-envelope/src/cose_vcdm.rs`.

### Active-Breach Impact Nullification ("Let the Attacker Attack")
- **Cryptographic Tripwire Decoy Leaves (`rust/trust-log/src/policy.rs`, `rust/nullifier-registry/src/registry.rs`):** Added indistinguishable decoy leaf commitments inside `BatchManifest` that atomically mark the parent `batch_id` revoked (`BATCH_REVOKED`) and record a `RevocationEvent` in `TrustLog` upon any triggered spend.
- **RFC 9943 Velocity Circuit Breakers (`rust/trust-log/src/policy.rs`):** Added sliding-window batch issuance caps (`VelocityPolicyConfig`: `max_notes_per_window`, `window_epochs`, `quarantine_threshold`, `quarantine_epochs`) blocking burst issuance under compromised delegate keys.
- **Zero-Trust Oblivious Relay (`rust/oblivious-relay/`):** Added `BlindRelay` encrypted factor-challenge routing alongside per-device "No Blind Signing" `CanonicalTxPreview` inspection across `master`, `Half A`, and `Half B`.
- **Crash-Safe Persistent Shard WAL (`rust/nullifier-registry/src/wal.rs`):** Implemented `ShardWal` with `TNWL` headers, CBOR records, SHA-256 checksums, `sync_data()`, crash-tail truncation, and fail-closed corruption detection.

### Formal Verification & Documentation Restructure
- Added three Lean 4 modules (`CurveFreeZKRelation.lean`, `TripwireRevocation.lean`, `VelocityPolicy.lean`) bringing the suite to **9 modules** verified with zero `sorry` placeholders (`proofs/lean_axiom_audit.txt`).
- Reorganized `docs/` cleanly into [`docs/core/`](docs/core/), [`docs/releases/v0.1.0/`](docs/releases/v0.1.0/), and [`docs/releases/v0.2.0/`](docs/releases/v0.2.0/), adding the accessible diagram-first architecture guide and the 6-attack Nullification Playbook.

## [v0.1.0] - 2026-12-07

### Formal Verification (Lean 4 `v4.36.0`)
- Verified six self-contained Lean 4 modules in `lean/TornNoteFormal/` (`16` Lake build jobs, zero `sorry`, zero warnings):
  - `Merkle.lean`: length-prefixed `encodeTuple` injectivity, domain-separated `EMPTY_LEAF` padding, strict depth/index bounds, and Circom boolean selector constraint proofs.
  - `Authorization.lean`: `verifyCore_complete`, strict-subset compromise resistance across all 7 strict subsets of `{master, A, B}`, anti-fabrication provenance (`no_out_of_inventory_fabrication`), action binding, V1/legacy domain separation, anti-note-splicing, and additive key-homomorphism scaffolding (`s = x + zA + zB => sG = X + ZA + ZB`).
  - `SpendStateMachine.lean`: inductive trace invariant proving `commitCount k <= 1`, `spentNotes k = true <-> commitCount k = 1`, outbox consistency, and terminal state immutability (`consumed`, `invalid`, `expired`).
  - `ZKRelation.lean`: transaction-independent nullifiers (`same_note_distinct_tx_same_nullifier`), injective witness secret binding, subgroup scalar alias elimination (`0 < s < babyJubSubOrder`), and zero-scalar rejection (`circom_rejects_zero_scalar`).
  - `ShamirGF256.lean`: exact `GF(2^8)` (`0x11b`) ring/field laws (`bv_decide` LRAT proofs), Lagrange recovery, $(t - 1)$-share secrecy ($t \in \{2, 3\}$), and enrollment-bound share admission (`admitAll_sound`).
  - `TrustLog.lean`: RFC 6962 / C2SP `LogCRHF` prefix consistency soundness (`consistency_proof_sound`), Byzantine witness quorum anti-equivocation (`quorum_honest_intersection` enforcing `2k > n + f`), and preventive delegation quota invariants (`delegation_quota_invariant`).
- Surfaced and proved five formal counterexamples: odd-leaf duplication root collision, unconstrained selector malleability, zero-scalar boundary acceptance, insufficiency of `2k > n` under $f \ge 1$ Byzantine witnesses, and detective-only unpoliced log over-issuance.

### Track 1 Cross-Language Parity & Hardening
- Resolved all five specification discrepancies across Lean 4, Rust, Java 21, Node.js, and Circom `2.2.3`:
  - Replaced odd-leaf trailing duplication with `EMPTY_LEAF = SHA-256(0x02 || "TORN-NOTE/empty-leaf/v1")` padding to `2^expectedDepth(noteCount)` and enforced `noteCount >= 1`, `0 <= index < noteCount`, `proof.length == expectedDepth(noteCount)`, and `(index >>> proof.length) == 0`.
  - Mandated domain-separated `0x00 || encodeTuple(...)` leaves and `0x01 || left || right` internal nodes, gating legacy raw concatenation behind explicit opt-in flags.
  - Bound public `batch_id` into both nullifier `eta` and `txDigest` in `zk/circuit/TornNote.circom`, `zk/reference.js`, and `ZKRelation.lean`.
  - Added `IsZero()` non-zero scalar guards (`0 < s < subOrder`) in `ValidBabyJubScalar` (`TornNote.circom`) and `circomScalarValid`.
  - Fixed NUL byte literal in `TransactionEnvelopeV1.idempotencyKey()` (`"TORN-NOTE/idempotency-key/v1\0"`).
- Locked all runtimes byte-for-byte to [`vectors/v1_golden.json`](vectors/v1_golden.json) and added Lean 4 & Rust CI verification in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

### Phase 2 Rust Chain-of-Trust Workspace (`rust/`)
- **`torn-note-trust-log` (`rust/trust-log/`):** Implemented RFC 6962 / C2SP `tlog-tiles` append-only log (`LogCRHF`), RFC 9943 admission quotas & revocations, tagged RFC 9942 `COSE_Sign1` receipts (`vds = 395`, `vdp = 396`), `2k > n + f` witness co-signing (`409 Conflict` on equivocation/rollback), HTTP endpoints, and `SpendBatchAnchor` support.
- **`torn-note-nullifier-registry` (`rust/nullifier-registry/`):** Implemented deterministic shard routing (`u32::from_be_bytes(eta[0..4]) % num_shards`), atomic per-shard spend state (`commit_count <= 1`, idempotent retries, `409 Conflict` double-spend rejection), Ed25519 `SpendReceipt` signing, and periodic `TrustLog` anchoring.
- **`torn-note-vc-envelope` (`rust/vc-envelope/`):** Implemented W3C VCDM 2.0 `COSE_Sign1` envelopes (`application/vc+cose`, `application/vp+cose`, `did:key:z6Mk...`), OpenID4VP `(nonce, aud)` binding, `RevocationView` checkpoint revocation enforcement, and end-to-end `verify_and_spend_vp` settlement.

### Canonical Documentation & Release Engineering
- Published synchronized whitepapers ([`docs/releases/v0.1.0/RESEARCH_WHITEPAPER_V0_1.md`](docs/releases/v0.1.0/RESEARCH_WHITEPAPER_V0_1.md), [`docs/releases/v0.1.0/paper/torn_note_whitepaper.tex`](docs/releases/v0.1.0/paper/torn_note_whitepaper.tex)), 12-chapter [`docs/core/MATHEMATICAL_OPERABILITY_REFERENCE.md`](docs/core/MATHEMATICAL_OPERABILITY_REFERENCE.md), and [`docs/core/BUSINESS_USE_CASES_AND_DEPLOYMENT.md`](docs/core/BUSINESS_USE_CASES_AND_DEPLOYMENT.md).
- Consolidated superseded legacy drafts and updated `showcase/` and root `README.md` for `v0.1.0`.
