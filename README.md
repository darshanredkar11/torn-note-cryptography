# Torn Note Cryptography (`v0.1.0`)

> **Research & Reference Protocol Release (`v0.1.0`) — formally validated in Lean 4; see [Security Boundaries](docs/RESEARCH_WHITEPAPER.md#1-introduction--threat-model) before production deployment.**

**Torn Note** is a zero-utility-compromise cryptographic authorization and blockchain-free tokenization architecture. It separates long-lived account identity (`master`) from a **pre-issued, finite, issuer-committed inventory** of single-use split-custody leaves (`A_i`, `B_i`), binds every authorization to an authoritative canonical transaction digest, and couples a **witnessed append-only transparency log** (IETF SCITT RFC 9942 / RFC 9943 & C2SP `tlog-tiles`) to **deterministic sharded nullifier consensus** wrapped in **W3C VCDM 2.0 / OpenID4VP COSE envelopes**.

---

## Core Architecture

Rather than replicating a global smart-contract VM, Torn Note splits trust into two minimal, composable planes:

1. **Plane A — Immutable Chain of Trust ([`rust/trust-log/`](rust/trust-log/)):**
   - **Tier 0 (Root Anchor):** Offline HSM signs quota-bounded `DelegationCert`s and monotonic `RevocationEvent`s.
   - **Tier 1 (Delegated Issuer):** Signs sequential `BatchManifest` commitments (`batch_seq < max_batches`, `note_count <= max_note_count`), admitted only under preventive RFC 9943 policy checks and witnessed by a Byzantine fault-tolerant quorum ($2k > n + f$) emitting tagged RFC 9942 `COSE_Sign1` inclusion receipts (`vds = 395`, `vdp = 396`) and immutable 256-leaf C2SP `tlog-tiles`.
2. **Plane B — Zero-Utility Custody & Linearizable Sharded Spends ([`rust/nullifier-registry/`](rust/nullifier-registry/), [`java/`](java/business-identity-wallet/README.md), [`node/`](node/), [`zk/`](zk/)):**
   - **Tier 3 (Split-Custody Leaves):** `master`, $A_i$, and $B_i$ reside across independent custody domains; capturing any strict subset (`< 3` factors), inventing rogue keys, or scraping spent note keys yields **zero** spend utility.
   - **Deterministic Nullifier Sharding:** Spending routes deterministically to shard `u32_be(eta[0..4]) % M` (`commitCount <= 1`, idempotent retries, `409 Conflict` on conflicting double-spends) with periodic `SpendBatchAnchor` Merkle roots anchored back into `TrustLog`.
   - **Standards Interoperability ([`rust/vc-envelope/`](rust/vc-envelope/)):** Wraps `DelegationVc` & `BatchManifestVc` (`application/vc+cose`) and OpenID4VP-bound `AuthorizationVp` (`application/vp+cose`) via `did:key:z6Mk...`, enforced end-to-end by `verify_and_spend_vp`.

---

## Repository Structure

```text
torn-note-cryptography/
├── CHANGELOG.md                          # v0.1.0 release milestones
├── README.md                             # Project overview & verification guide
├── docs/
│   ├── RESEARCH_WHITEPAPER.md            # Official technical paper (Markdown + KaTeX + Mermaid)
│   ├── paper/torn_note_whitepaper.tex    # Self-contained LaTeX camera-ready paper source
│   ├── MATHEMATICAL_OPERABILITY_REFERENCE.md  # 12-chapter formal spec & cross-reference matrix
│   ├── BUSINESS_ARCHITECTURE_AND_USE_CASES.md # Executive & enterprise deployment blueprint
│   └── images/                           # Protocol SVG figures
├── lean/                                 # Lean 4 (v4.36.0) formal proofs (6 modules, 0 sorry)
│   └── TornNoteFormal/
├── rust/                                 # Phase 2 Rust workspace (rustc 1.97.0)
│   ├── trust-log/                        # RFC 9942/9943 witnessed transparency log & C2SP tiles
│   ├── nullifier-registry/               # Deterministic sharded spend state & TrustLog anchoring
│   └── vc-envelope/                      # W3C VCDM 2.0 COSE & OpenID4VP verifier pipeline
├── java/                                 # Core Java 21 library + Business Identity Wallet (WebAuthn/Mongo)
├── node/                                 # Node.js Core prototype, GF(256) Bound Shamir vault & benchmarks
├── zk/                                   # Circom 2.2.3 circuit (TornNote.circom) & SHA-256 reference twin
├── vectors/
│   └── v1_golden.json                    # Cross-language golden vector locking Lean, Rust, Java & Node
├── proofs/                               # Portable Groth16, COSE/RFC 9942 bundle & Lean axiom audit proofs
├── simulations/                          # Multi-runtime interactive CLI simulation runner (`run_simulations.sh`)
├── showcase/                             # Next.js 16 static showcase & interactive cryptography labs
└── .github/workflows/                    # CI matrices for Lean 4, Rust, Java, Node, Circom & Pages
```

---

## Documentation Suite

| Document | Audience & Focus |
|---|---|
| [Research Whitepaper (Markdown)](docs/RESEARCH_WHITEPAPER.md) & [LaTeX Source](docs/paper/torn_note_whitepaper.tex) | Threat model, **Zero-Utility Compromise** definition, 6 Lean 4 verification modules, 5 machine-checked counterexamples, RFC 9942/9943 + sharded nullifiers, W3C VCDM 2.0, and empirical benchmarks |
| [Mathematical & Component Operability Reference](docs/MATHEMATICAL_OPERABILITY_REFERENCE.md) | 12 bottom-up chapters (`encodeTuple` $\to$ `verify_and_spend_vp`) with formal byte layouts, Lean theorems, cross-runtime symbols, error contracts, and a Master Cross-Reference Matrix |
| [Business Architecture & Use Cases](docs/BUSINESS_ARCHITECTURE_AND_USE_CASES.md) | Enterprise tradeoffs, 5 real-world problem breakdowns with Mermaid sequence flows, blast-radius comparison, cloud/multi-org deployment topologies, compliance mapping, and phased rollout |
| [Simulation & Benchmark Report](docs/SIMULATION_AND_BENCHMARK_REPORT.md) | Reproducible real-life scenario traces, Groth16 `pot15` / Rust `--release` / Node benchmarks, portable offline [`proofs/`](proofs/), and [`simulations/run_simulations.sh`](simulations/run_simulations.sh) |
| [Rust Workspace Guide](rust/README.md), [Lean Formalization](lean/README.md), [Java Business Wallet](java/business-identity-wallet/README.md) | Module-specific build, API, and deployment instructions |
| [Changelog](CHANGELOG.md) | `v0.1.0` milestone summary |

---

## Formal Verification & Cross-Language Parity

All mathematical invariants are machine-checked in Lean 4 (`v4.36.0`, zero `sorry`) across six modules relying on standard axioms (`propext`, `Classical.choice`, `Quot.sound`, plus `bv_decide` LRAT SAT checks for `BitVec 8` `GF(256)` arithmetic):

| Lean 4 Module | Key Proven Properties | Refinements & Counterexamples Closed (`v0.1.0`) |
|---|---|---|
| [`Merkle.lean`](lean/TornNoteFormal/Merkle.lean) | `encodeTuple_injective`, `perfectTree_verify_sound`, `verifyMerkleStrict_rejects_padding_slot` | Replaced odd-leaf duplication (`odd_leaf_duplication_root_collision`) with `EMPTY_LEAF` (`0x02`) + strict bounds across Lean, Rust, Java, and Node; proved quadratic selector `b(b-1)=0` necessity |
| [`Authorization.lean`](lean/TornNoteFormal/Authorization.lean) | `strict_subset_insufficiency` (all 7 strict subsets), `no_out_of_inventory_fabrication`, `v1_prevents_note_splicing`, `scaffolding_key_homomorphism` | Hard-gated legacy unprefixed concatenation behind opt-in flags; enforced domain-separated `0x00`/`0x01` hashing locked to [`vectors/v1_golden.json`](vectors/v1_golden.json) |
| [`SpendStateMachine.lean`](lean/TornNoteFormal/SpendStateMachine.lean) | `reachable_store_invariant` (`commitCount k <= 1`, outbox consistency), `terminal_state_immutable` | Enforced in Java `BoundAuthorizationStore`, `zk/reference.js` `NullifierSet`, and per-shard Rust `NullifierShard::commit` |
| [`ZKRelation.lean`](lean/TornNoteFormal/ZKRelation.lean) | `same_note_distinct_tx_same_nullifier`, `nullifier_uniquely_binds_note_secrets`, `circom_rejects_zero_scalar` | Added `batch_id` public input and `IsZero()` non-zero scalar guard (`0 < s < subOrder`) in [`TornNote.circom`](zk/circuit/TornNote.circom) & [`zk/reference.js`](zk/reference.js) |
| [`ShamirGF256.lean`](lean/TornNoteFormal/ShamirGF256.lean) | `gfMul_inv_cancel` (`0x11b`), `shamir_two_share_reconstruct`, `(t-1)`-share perfect secrecy, `admitAll_sound` | Verified against [`node/shamir.js`](node/shamir.js) and [`node/bound-shamir.js`](node/bound-shamir.js) |
| [`TrustLog.lean`](lean/TornNoteFormal/TrustLog.lean) | `consistency_proof_sound`, `quorum_honest_intersection`, `delegation_quota_invariant` | Proved `2k > n` fails under `f=1` Byzantine witness (`two_k_gt_n_insufficient_with_one_byzantine`), requiring **`2k > n + f`** and preventive RFC 9943 admission (`unpoliced_log_allows_over_issuance`) |

Cross-runtime parity across Lean, Rust, Java, Node.js, and Circom is locked to [`vectors/v1_golden.json`](vectors/v1_golden.json) (and [`TransactionEnvelopeV1.java`](java/business-identity-wallet/src/main/java/io/tornnote/wallet/TransactionEnvelopeV1.java#L108) enforces the canonical NUL-terminated `"TORN-NOTE/idempotency-key/v1\0"` domain).

---

## Build & Verification Commands

| Suite | Command | Expected Output (`v0.1.0`) |
|---|---|---|
| **Lean 4 Proofs** | `cd lean && lake clean && lake build` | `Build completed successfully (16 jobs)`, zero warnings |
| **Rust Chain-of-Trust** | `cd rust && cargo test --workspace --all-targets` *(or `--offline`)* | `16` integration tests passed (`trust-log`: 6, `nullifier-registry`: 3, `vc-envelope`: 7), zero warnings |
| **Node.js & ZK Ref** | `cd node && npm test` | `49/49` tests passed (`index`, `shamir`, `bound-shamir`, `identity-vault`, `zk/reference`) |
| **Java Core & Wallet** | `cd java && gradle test :business-identity-wallet:test` | `:test` `4/4` passed; `:business-identity-wallet:test` `27` passed (`6` Mongo specs require `MONGODB_TEST_URI`) |
| **Circom Circuit** | `cd zk/circuit && npm install && circom TornNote.circom --r1cs --wasm --sym --inspect --sanity_check 2 --output build -l node_modules && npm test` | `16,671` non-linear + `4,944` linear constraints; `256` positive + `16` attacks + `10,000` differential vectors |
| **Static Showcase** | `cd showcase && npm install && npm run typecheck && npm run build` | Static Next.js export under `showcase/out/` |

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
