# Torn Note Documentation Index (`v1.0.0` GA)

The documentation is organized by **role**, **frozen wire contract & SDKs**, **release evolution** (`v0.1.0` $\to$ `v1.0.0`), consolidated **benchmarks**, and **timeless core mathematics & enterprise architecture**.

## Start By Role

| If You Are A... | Start Here | What You Get |
|---|---|---|
| **Developer** | [`guides/DEVELOPERS.md`](guides/DEVELOPERS.md) & [`../sdks/README.md`](../sdks/README.md) | 2-tier OAuth integration, Single-Core SDKs (WASM/TS, Swift, Kotlin, Python, Java FFM + Spring Boot), [`WIRE_CONTRACT_V1.md`](WIRE_CONTRACT_V1.md) |
| **DevOps / Platform Engineer** | [`guides/DEVOPS.md`](guides/DEVOPS.md) & [`../deploy/helm/torn-note-server/`](../deploy/helm/torn-note-server/Chart.yaml) | Distroless Docker image, Helm Chart (`/readyz` hydration + Headless SRV), Envoy `ext_authz` sidecar, key rotation |
| **SRE / Security Ops** | [`guides/SRE.md`](guides/SRE.md) | Prometheus alerts (`/metrics` + `ServiceMonitor`), SIEM ingestion (`/admin/v1/siem`), Zero-CRL surgical leaf decoy runbook |
| **CTO / CISO / Architect** | [`guides/CTO_EXECUTIVE_BRIEF.md`](guides/CTO_EXECUTIVE_BRIEF.md) | Business risk analysis, WAF/bot TCO reduction (`296 B` vs `87,008 B`), quantum posture & compliance adoption roadmap |

```mermaid
flowchart LR
    CORE["docs/core/\nTimeless Math & Architecture"] --> V2["v0.2.0\nPQC & Hardening"]
    V2 --> V3["v0.3.0\nPlonky3 O(1) Offline"]
    V3 --> V35["v0.3.5\nKlein Bottle Manifold"]
    V35 --> V4["v0.4.0\nPasswordless Adapter"]
    V4 --> V5["v0.5.0\nSurgical Leaf Decoys"]
    V5 --> V6["v0.6.0\nEntangled Mesh & Proxy"]
    V6 --> GA["v1.0.0 GA\nFrozen Wire, Deploy & SDKs"]
```

---

## Release-Wise Specifications & Evidence

| Release | Core Capability | Spec Doc | Formal Proof / Adversarial Gate | Benchmark Runner |
|---|---|---|---|---|
| **`v1.0.0` GA** | **Frozen `v1` Wire Contract, Packaging (`deploy/`) & Single-Core SDKs (`rust/sdk-core/`, `sdks/`):** Distroless Docker, Helm Chart (Headless SRV + Vault CSI), Envoy `ext_authz`, WASM/UniFFI/C-ABI/JVM SDKs | [`WIRE_CONTRACT_V1.md`](WIRE_CONTRACT_V1.md) & [`../sdks/README.md`](../sdks/README.md) | Gates G1–G4 (`ga_v1_gates.rs`, `59/59` Rust tests, `102` Lean theorems, `54/54` Node tests) | `cargo run --offline --release -p torn-note-sdk-core --bin gen_v1_golden` |
| **`v0.6.0`** | **Entangled Mesh & Proxy (`torn-note-mesh`, `torn-note-server`):** XOR discovery, Klein node admission, 32 B $\Psi_t$, 1-RTT `/readyz` hydration, multi-tenancy, `KeyRing` rotation, `/metrics` & SIEM | [`ENTANGLED_MESH_SERVER.md`](ENTANGLED_MESH_SERVER.md) | Gates M1–M4 (`adversarial_mesh_gates.rs`) + Gate M5 ([`EntangledMesh.lean`](../lean/TornNoteFormal/EntangledMesh.lean)) | `cargo run --offline --release -p torn-note-server --example mesh_bench` |
| **`v0.5.0`** | **Zero-CRL Surgical Leaf Decoys:** Address-blind `LeafAddress`, single-pass TTL (`1`), `O(window)` `SurgicalDecoyTable` flipping only compromised leaves to `-1` | [`SURGICAL_LEAF_DECOY_REVOCATION.md`](SURGICAL_LEAF_DECOY_REVOCATION.md) | Gates R1–R4 (`adversarial_surgical_revocation.rs`) + Gate R5 ([`SurgicalRevocation.lean`](../lean/TornNoteFormal/SurgicalRevocation.lean)) | `SEED=0x544F524E_00000005 cargo run --offline --release --example surgical_revocation_bench` |
| **`v0.4.0`** | Drop-in RFC 8693 / RFC 7662 / RFC 9964 `AKP` Passwordless Sidecar (`torn-note-adapter`) | [`POST_QUANTUM_PASSWORDLESS_ADAPTER.md`](POST_QUANTUM_PASSWORDLESS_ADAPTER.md) | Gates A1–A4 (`adversarial_adapter_gates.rs`) + Gate A5 ([`PasswordlessAdapter.lean`](../lean/TornNoteFormal/PasswordlessAdapter.lean)) | `SEED=0x544F524E_00000004 cargo run --offline --release --example adapter_bench` |
| **`v0.3.5`** | Non-orientable Klein Bottle state machine ($\sigma \in \{+1, -1\}$), twist padder, $O(1)$ vs $O(N)$ labyrinth, Neck CRL | [`KLEIN_BOTTLE_STATE_MACHINE.md`](KLEIN_BOTTLE_STATE_MACHINE.md) | Gates K1–K4 (`adversarial_klein_bottle.rs`) + Gate K5 ([`KleinBottle.lean`](../lean/TornNoteFormal/KleinBottle.lean)) | `SEED=0x544F524E_00000002 cargo run --offline --release --example klein_bench` |
| **`v0.3.0`** | Sound `Plonky3 0.8.0` AIR (`TornNoteRatchetAir` + `O(1)` Folded `EpochStepAir`/`SpendStepAir`) over `BLAKE3`/`SHAKE256` | [`releases/v0.3.0-plonky3-offline-pqc.md`](releases/v0.3.0-plonky3-offline-pqc.md) | Gate 4 (`stark_tests.rs`, `adversarial_gates_4_5.rs`) | `SEED=0x544F524E_00000001 cargo run --offline --release --example audit_bench` |
| **`v0.2.0`** | Epoch ring eviction, `EpochGate`, signed CRDT gossip + Delta CRL/Bloom, AiTM channel binding, tripwires, velocity caps | [`releases/v0.2.0-hardening.md`](releases/v0.2.0-hardening.md) & [`releases/v0.2.0/`](releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md) | Gates 1–3 & 5 (`adversarial_gates_1_3.rs`) + [`CurveFreeZKRelation`](../lean/TornNoteFormal/CurveFreeZKRelation.lean), [`TripwireRevocation`](../lean/TornNoteFormal/TripwireRevocation.lean), [`VelocityPolicy`](../lean/TornNoteFormal/VelocityPolicy.lean) | `SEED=0x544F524E_00000001 cargo run --offline --release --example audit_bench` |
| **`v0.1.0`** | Classical 3-of-3 Ed25519 + BN254 Groth16 differential baseline + RFC 9942/9943 `TrustLog` | [`releases/v0.1.0/RESEARCH_WHITEPAPER_V0_1.md`](releases/v0.1.0/RESEARCH_WHITEPAPER_V0_1.md) & [`BN254_DEPRECATION_ADVISORY.md`](releases/v0.1.0/BN254_DEPRECATION_ADVISORY.md) | `6` baseline Lean modules (`vectors/v1_golden.json` parity) | [`releases/v0.1.0/SIMULATION_AND_BENCHMARK_REPORT_V0_1.md`](releases/v0.1.0/SIMULATION_AND_BENCHMARK_REPORT_V0_1.md) |
| **Ledger** | Consolidated cross-release empirical latency, throughput & memory tables | [`BENCHMARKS.md`](BENCHMARKS.md) | All Rust `--release` runners | All commands indexed in [`BENCHMARKS.md`](BENCHMARKS.md) |

---

## Core Protocol Documentation (`docs/core/`)

| Document | Description |
| :--- | :--- |
| [`ARCHITECTURE_AND_PHILOSOPHY.md`](core/ARCHITECTURE_AND_PHILOSOPHY.md) | Diagram-first overview of Zero-Utility Compromise ("Let the Attacker Attack"), 3-of-3 split custody, witnessed RFC 9942/9943 Chain of Trust, and 12 Lean 4 verification modules (`97` theorems) |
| [`MATHEMATICAL_OPERABILITY_REFERENCE.md`](core/MATHEMATICAL_OPERABILITY_REFERENCE.md) | Bottom-up formal specification (`encodeTuple` through `OpenID4VP` + PQC extensions) with Master Cross-Reference Matrix |
| [`BUSINESS_USE_CASES_AND_DEPLOYMENT.md`](core/BUSINESS_USE_CASES_AND_DEPLOYMENT.md) | Real-world enterprise problem domains, blast-radius comparisons, multi-org cloud topologies, compliance mapping, and phased rollout |

---

## Current `v0.2.0` Reference Docs (`docs/releases/v0.2.0/`)

| Document | Description |
| :--- | :--- |
| [`RELEASE_SPEC_AND_MIGRATION.md`](releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md) | Migration from BN254/BabyJubjub to curve-free PQC STARKs, `SignatureSuite::HybridPq`, and active-breach nullification controls |
| [`ATTACK_NULLIFICATION_PLAYBOOK.md`](releases/v0.2.0/ATTACK_NULLIFICATION_PLAYBOOK.md) | Visual walkthrough of 6 real cyberattacks (RAM infostealers, relay takeover, KMS heist, SDK poisoning, shard crash/DDoS, quantum/BN254 curve breaks) |
| [`SIMULATION_AND_BENCHMARK_REPORT.md`](releases/v0.2.0/SIMULATION_AND_BENCHMARK_REPORT.md) | Measured `v0.2.0` vs `v0.1.0` `--release` scenario comparison (`120,351.8 ops/sec` 8-shard storm) |
