# Torn Note Cryptography (`v0.2.0`)

> **Curve-Free Post-Quantum & Active-Breach Impact-Nullification Architecture — formally verified across 9 Lean 4 modules (`0 sorry`); see [Core Architecture & Philosophy](docs/core/ARCHITECTURE_AND_PHILOSOPHY.md) and the [v0.2.0 Release Spec](docs/releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md).**

**Torn Note** is a zero-utility-compromise cryptographic authorization and blockchain-free tokenization architecture. It assumes the adversary *already* breached endpoints, scraped runtime RAM, hijacked coordinator relays, or compromised delegated KMS keys—and ensures every stolen artifact collapses into mathematically worthless garbage.

---

## Core Architecture (`v0.2.0`)

Torn Note decouples supply governance from spend linearizability and replaces brittle elliptic-curve/pairing assumptions with curve-free symmetric hashing and hash-based PQ signatures:

1. **Curve-Free Post-Quantum Spend Relation ([`rust/zk-stark/`](rust/zk-stark/), [`CurveFreeZKRelation.lean`](lean/TornNoteFormal/CurveFreeZKRelation.lean)):**
   - Replaces BN254 Groth16 & BabyJubjub (`v0.1.0`, deprecated in [`BN254_DEPRECATION_ADVISORY.md`](docs/releases/v0.1.0/BN254_DEPRECATION_ADVISORY.md)) with 4-limb **Goldilocks ($p = 2^{64} - 2^{32} + 1$) + Poseidon2** key derivation (`derive_note_key`, `derive_nullifier_pq`) and a 16-query SHA-256 Merkle-IOP **FRI-STARK** prover & verifier (**`1.783 ms`** prove / **`0.522 ms`** verify in `--release`, **0 elliptic curves**).
2. **Witnessed Chain of Trust + Hybrid PQC ([`rust/trust-log/`](rust/trust-log/)):**
   - **Tier 0 -> Tier 2:** Root HSM delegates quota- and velocity-bounded `DelegationCert`s and `BatchManifest`s to an append-only transparency log (`RFC 6962` / `C2SP tlog-tiles`), witnessed by a Byzantine quorum ($2k > n + f$) emitting tagged RFC 9942 `COSE_Sign1` receipts (`vds = 395`, `vdp = 396`).
   - **`SignatureSuite::HybridPq`:** Pairs classical **Ed25519** with stateless hash-based **SLH-DSA-SHA2-FORS** signatures across credentials, checkpoints, and receipts (`0.627 ms` sign / `0.115 ms` verify).
   - **`VelocityPolicyConfig`:** Enforces sliding-window batch rate limits and quarantine cooldowns against compromised delegate KMS bursts.
3. **Active Nullification, Oblivious Relay & Crash-Safe Sharding ([`rust/oblivious-relay/`](rust/oblivious-relay/), [`rust/nullifier-registry/`](rust/nullifier-registry/), [`rust/vc-envelope/`](rust/vc-envelope/)):**
   - **3-of-3 Split Custody & No Blind Signing:** `BlindRelay` routes MAC-authenticated encrypted challenges across `master`, $A_i$, and $B_i$, while `FactorDevice::review_and_sign` rejects payload swaps (`CanonicalTxPreview`) before aggregation.
   - **Cryptographic Tripwire Decoys:** Indistinguishable decoy leaves committed inside `BatchManifest` atomically trigger `BATCH_REVOKED` + `TrustLogEvent::Revoke` across all shards when poked (`TripwireRevocation.lean`).
   - **Deterministic Sharding & Persistent WAL:** Spends route via `u32_be(eta[0..4]) % M` (`120,351.8 ops/sec` measured across 8 shards) backed by `ShardWal` (`TNWL` framed CBOR + SHA-256 checksums + `sync_data()`), wrapped in **W3C VCDM 2.0 / OpenID4VP** COSE envelopes (`verify_and_spend_vp`).

---

## Documentation Suite

Documentation is separated into **timeless core specs** (`docs/core/`) and **versioned release snapshots** (`docs/releases/`). See [`docs/README.md`](docs/README.md) for the full map.

| Location | Focus |
| :--- | :--- |
| [`docs/core/ARCHITECTURE_AND_PHILOSOPHY.md`](docs/core/ARCHITECTURE_AND_PHILOSOPHY.md) | Diagram-first overview of Zero-Utility Compromise ("Let the Attacker Attack"), 4-tier architecture, and 9 Lean 4 modules |
| [`docs/core/MATHEMATICAL_OPERABILITY_REFERENCE.md`](docs/core/MATHEMATICAL_OPERABILITY_REFERENCE.md) | Formal algebraic definitions, byte layouts, cross-runtime symbols, error contracts, and Master Cross-Reference Matrix |
| [`docs/core/BUSINESS_USE_CASES_AND_DEPLOYMENT.md`](docs/core/BUSINESS_USE_CASES_AND_DEPLOYMENT.md) | Real-world enterprise problem domains, blast-radius comparisons, multi-org cloud topologies, compliance mapping, and rollout plan |
| [`docs/releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md`](docs/releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md) | `v0.2.0` curve-free PQC architecture, active-nullification controls, and migration checklist |
| [`docs/releases/v0.2.0/ATTACK_NULLIFICATION_PLAYBOOK.md`](docs/releases/v0.2.0/ATTACK_NULLIFICATION_PLAYBOOK.md) | Visual Mermaid walkthroughs of 6 real cyberattacks and why each collapses into zero utility |
| [`docs/releases/v0.2.0/SIMULATION_AND_BENCHMARK_REPORT.md`](docs/releases/v0.2.0/SIMULATION_AND_BENCHMARK_REPORT.md) | Measured `v0.2.0` vs. `v0.1.0` benchmarks (`--release` scenarios, STARK/HybridPq latencies, 8-shard storm) |
| [`docs/releases/v0.1.0/`](docs/releases/v0.1.0/) | Frozen `v0.1.0` baseline ([Research Whitepaper](docs/releases/v0.1.0/RESEARCH_WHITEPAPER_V0_1.md), [LaTeX Source](docs/releases/v0.1.0/paper/torn_note_whitepaper.tex), [Benchmarks](docs/releases/v0.1.0/SIMULATION_AND_BENCHMARK_REPORT_V0_1.md), [BN254 Deprecation](docs/releases/v0.1.0/BN254_DEPRECATION_ADVISORY.md)) |
| [`CHANGELOG.md`](CHANGELOG.md) | Release milestones for `v0.2.0` and `v0.1.0` |

---

## Repository Structure

```text
torn-note-cryptography/
├── docs/
│   ├── README.md                         # Documentation navigation index
│   ├── core/                             # Timeless philosophy, formal spec & deployment blueprints
│   ├── releases/v0.2.0/                  # Current v0.2.0 PQC spec, attack playbook & benchmarks
│   ├── releases/v0.1.0/                  # Frozen v0.1.0 whitepaper, LaTeX & BN254 advisory
│   └── images/                           # Architecture SVG figures
├── lean/TornNoteFormal/                  # 9 Lean 4 modules (0 sorry; CurveFree, Tripwire, Velocity)
├── rust/
│   ├── trust-log/                        # RFC 9942/9943 log, 2k > n+f witnesses, Velocity, HybridPq
│   ├── nullifier-registry/               # Deterministic sharding, tripwire bans & SHA-256 ShardWal
│   ├── zk-stark/                         # Curve-free Goldilocks Poseidon2 FRI-STARK prover/verifier
│   ├── oblivious-relay/                  # BlindRelay encrypted transport + No-Blind-Signing checks
│   └── vc-envelope/                      # W3C VCDM 2.0 / OpenID4VP verifier, simulate & proof CLI
├── java/                                 # Java 21 core library & Business Identity Wallet
├── node/                                 # Node.js core, GF(256) Bound Shamir vault & scenarios
├── zk/                                   # Legacy v0.1.0 Circom BN254 reference baseline
├── vectors/v1_golden.json                # Cross-language golden vector (Lean, Rust, Java, Node)
├── proofs/                               # Portable STARK, Groth16, COSE bundle & Lean axiom audit
├── simulations/                          # Multi-runtime simulation script (run_simulations.sh)
└── showcase/                             # Interactive Next.js GitHub Pages showcase
```

---

## Build & Verification Commands

| Suite | Command | Scope |
| :--- | :--- | :--- |
| **Lean 4 Proofs** | `cd lean && lake clean && lake build` | All `9` Lean 4 modules (`0 sorry`), backed by [`proofs/lean_axiom_audit.txt`](proofs/lean_axiom_audit.txt) |
| **Rust `v0.2.0` Workspace** | `cd rust && cargo test --offline --workspace --all-targets` | `30` tests across all `5` crates (`trust-log`, `nullifier-registry`, `zk-stark`, `oblivious-relay`, `vc-envelope`) |
| **Interactive Simulations** | `./simulations/run_simulations.sh --scenario all` | Runs all `v0.1` + `v0.2` scenarios + verifies portable STARK & COSE artifacts |
| **Node.js & ZK Ref** | `cd node && npm test` | Core parity, `GF(256)` Bound Shamir, Identity Vault & scenario suites |
| **Java Core & Wallet** | `cd java && gradle test :business-identity-wallet:test` | Java 21 core + WebAuthn Business Identity Wallet (`MongoPersistenceIntegrationTest` skips without `MONGODB_TEST_URI`) |
| **Static Showcase** | `cd showcase && npm run artifacts && npm run typecheck && npm run build` | Next.js static export (`showcase/out/`) |

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
