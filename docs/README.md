# Torn Note Documentation Index

The documentation is strictly organized into **timeless core architecture** (`docs/core/`) and **versioned release snapshots** (`docs/releases/`).

```mermaid
flowchart TB
    DOCS["docs/README.md"] --> CORE["docs/core/\nTimeless Architecture & Math"]
    DOCS --> V2["docs/releases/v0.2.0/\nCurrent Release (Curve-Free PQC + Active Nullification)"]
    DOCS --> V1["docs/releases/v0.1.0/\nFrozen Classical Baseline"]
```

---

## Core Protocol Documentation (`docs/core/`)

| Document | Description |
| :--- | :--- |
| [`KLEIN_BOTTLE_STATE_MACHINE.md`](KLEIN_BOTTLE_STATE_MACHINE.md) | `v0.3.5` Klein Bottle non-orientable active defense ($\sigma \in \{+1, -1\}$), constant-time twist padder, $O(1)$ server / $O(N)$ bot asymmetry, Gates K1–K4 benchmarks & Gate K5 Lean 4 proofs |
| [`ARCHITECTURE_AND_PHILOSOPHY.md`](core/ARCHITECTURE_AND_PHILOSOPHY.md) | Diagram-first overview of Zero-Utility Compromise ("Let the Attacker Attack"), 3-of-3 split custody, witnessed RFC 9942/9943 Chain of Trust, and 10 Lean 4 verification modules |
| [`MATHEMATICAL_OPERABILITY_REFERENCE.md`](core/MATHEMATICAL_OPERABILITY_REFERENCE.md) | Bottom-up formal specification (`encodeTuple` through `OpenID4VP` + `v0.2.0` Goldilocks STARK, tripwires, velocity breakers, `BlindRelay`, and `ShardWal`) with Master Cross-Reference Matrix |
| [`BUSINESS_USE_CASES_AND_DEPLOYMENT.md`](core/BUSINESS_USE_CASES_AND_DEPLOYMENT.md) | Real-world enterprise problem domains, blast-radius comparisons, multi-org cloud topologies, compliance mapping, and phased rollout |

---

## Current Release — `v0.2.0` (`docs/releases/v0.2.0/`)

| Document | Description |
| :--- | :--- |
| [`RELEASE_SPEC_AND_MIGRATION.md`](releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md) | Migration from BN254/BabyJubjub to `torn-note-zk-stark` (Goldilocks $p = 2^{64} - 2^{32} + 1$ + Poseidon2 FRI) + `SignatureSuite::HybridPq` (`Ed25519 + SLH-DSA-SHA2-FORS`) + active-breach nullification controls |
| [`ATTACK_NULLIFICATION_PLAYBOOK.md`](releases/v0.2.0/ATTACK_NULLIFICATION_PLAYBOOK.md) | End-to-end visual walkthrough of 6 real cyberattacks (RAM infostealers, relay takeover, KMS heist, SDK poisoning, shard crash/DDoS, quantum/BN254 curve breaks) |
| [`SIMULATION_AND_BENCHMARK_REPORT.md`](releases/v0.2.0/SIMULATION_AND_BENCHMARK_REPORT.md) | Side-by-side `v0.2.0` vs. `v0.1.0` measured benchmarks (`--release` scenarios, STARK `1.783 ms` prove / `0.522 ms` verify, `120,351.8 ops/sec` 8-shard storm) |

---

## Historical Release Archive — `v0.1.0` (`docs/releases/v0.1.0/`)

| Document | Description |
| :--- | :--- |
| [`BN254_DEPRECATION_ADVISORY.md`](releases/v0.1.0/BN254_DEPRECATION_ADVISORY.md) | Deprecation notice explaining why BN254 Groth16 & BabyJubjub were retired after `v0.1.0` |
| [`RESEARCH_WHITEPAPER_V0_1.md`](releases/v0.1.0/RESEARCH_WHITEPAPER_V0_1.md) & [LaTeX Source](releases/v0.1.0/paper/torn_note_whitepaper.tex) | Frozen `v0.1.0` classical baseline research paper |
| [`SIMULATION_AND_BENCHMARK_REPORT_V0_1.md`](releases/v0.1.0/SIMULATION_AND_BENCHMARK_REPORT_V0_1.md) | Frozen `v0.1.0` Groth16 `pot15`, Node.js, Java, and Rust empirical benchmark report |
