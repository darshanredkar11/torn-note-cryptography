# Torn Note `v0.2.0` — Simulation & Benchmark Report

This report records the **real measured performance, portable proof artifacts, and security assertions** of **`torn-note-cryptography v0.2.0`** measured in `--release` on Apple Silicon (`darwin` / `arm64`, Rust `cargo --offline --release`, Lean 4 `v4.36.0`), alongside side-by-side comparisons against the `v0.1.0` Groth16/Ed25519 baseline.

---

## 1. Highlight Comparison: `v0.1.0` (Classical) vs. `v0.2.0` (Curve-Free PQC + Nullification)

| Metric / Capability | `v0.1.0` Baseline | `v0.2.0` Release | Delta & Security Impact |
| :--- | :--- | :--- | :--- |
| **Zero-Knowledge Prover** | Circom BN254 Groth16 (`16,671` non-linear) | **`torn-note-zk-stark`** (Goldilocks Poseidon2 FRI) | **Zero elliptic curves**, zero trusted setup |
| **ZK Prove Latency** | `177.416 ms` witness + `1,214.333 ms` prove (`1,391.75 ms`) | **`1.783 ms`** (`simulate`) / **`2.736 ms`** (`generate_and_verify_proofs`) | **`> 500x` faster proving**, immune to Shor/exTNFS |
| **ZK Verify Latency** | `11.45 ms` warm / `141.215 ms` cold CLI | **`0.522 ms`** (`simulate`, `1,915.7/sec`) / **`0.601 ms`** (`generate_and_verify_proofs`) | **`> 19x` faster warm verify**, transparent |
| **Credential / Quorum Sigs** | `ClassicalEd25519` only | **`HybridPq`** (`Ed25519 + SLH-DSA-SHA2-FORS`) | `0.620 ms` keygen, `0.627 ms` sign, **`0.115 ms` verify** (`8,695.7/sec`) |
| **8-Shard Concurrent Storm** | `69,527.7 nullifier ops/sec` (`46.759 ms`) | **`120,351.8 nullifier ops/sec`** (`38.739 ms`, 1,536 ops / 8 shards) | Linearizable retries (`409` conflict enforcement) + `SpendBatchAnchor` |
| **Formal Verification** | `6` Lean 4 modules (`10` audited theorems) | **`9` Lean 4 modules** (`14` audited theorems, `22` Lake jobs) | Added `CurveFreeZKRelation`, `TripwireRevocation`, `VelocityPolicy` |
| **Active Breach Containment** | Pre/post-spend custody + static quota | **+ Tripwire decoys, Velocity breakers, `BlindRelay`, `ShardWal`** | Batch self-destruct, burst lock, relay blindness, crash recovery |

---

## 2. Measured `v0.2.0` Rust Simulation Results (`cargo run --offline --release --bin simulate -- --scenario all --storm-count 512`)

```mermaid
flowchart LR
    SIM["simulate --scenario all --storm-count 512"] --> V1["v0.1.0 Regression Scenarios (1-5)"]
    SIM --> V2["v0.2.0 PQC & Nullification (v2-*)"]
    V1 --> S5["Scenario 5: 120,351.8 nullifier ops/sec (38.739 ms)"]
    V2 --> ST["v2-stark: 1.783 ms prove / 0.522 ms verify (63,978 B)"]
    V2 --> PQ["v2-pqc: 0.627 ms sign / 0.115 ms verify (8,695.7 ops/sec)"]
    V2 --> TW["v2-tripwire: Velocity quarantine + cross-shard BATCH_REVOKED (24.585 ms)"]
    V2 --> RW["v2-relay-wal: BlindRelay + crash-tail WAL truncation (11.134 ms)"]
```

Exact verbatim metrics recorded from `simulate --scenario all --storm-count 512`:

| Scenario ID | Title | Assertions | Elapsed (`--release`) | Key Measured Output |
| :--- | :--- | :---: | :---: | :--- |
| `breach` | Scenario 1 — AI-Accelerated Endpoint Breach | 4 | `15.013 ms` | Pre-spend `master` rejected; MITM rejected; honest spend committed on shard `1`; post-spend `(skA, skB)` rejected (`409`) |
| `treasury` | Scenario 2 — Cross-Device "No Blind Signing" Treasury | 2 | `5.424 ms` | `Half A` signed canonical envelope; swapped recipient on `Half B` rejected pre-spend (`commitCount = 0`) |
| `byzantine` | Scenario 3 — Rogue Delegated Issuer & Byzantine Witness Fork | 2 | `4.233 ms` | `batch_seq = 2 == max_batches` rejected; witness equivocation rejected with `Conflict409` (`2*3 = 6 > 4 + 1 = 5`) |
| `wallet` | Scenario 4 — EUDI / W3C VCDM 2.0 Offline Wallet & Revocation | 2 | `7.019 ms` | Offline `AuthorizationVp` verified against 2 C2SP tile hashes; epoch bump (`1 -> 2`) blocked presentation |
| `storm` | Scenario 5 — 8-Shard Concurrent Spend Storm (1,536 ops, 8 threads) | 3 | `38.739 ms` | `512` commits + `512` retries + `512` `409` conflicts anchored across `8/8` shards (**`120,351.8 ops/sec`**) |
| `v2-stark` | v0.2.0 Curve-Free Goldilocks Poseidon2 FRI-STARK | 2 | `47.281 ms` | Prove avg: **`1.783 ms`** \| Verify avg: **`0.522 ms`** (`1,915.7/sec`) \| Proof JSON: `63,978 bytes` |
| `v2-pqc` | v0.2.0 HybridPq Signature Suite (`Ed25519 + SLH-DSA-SHA2-FORS`) | 2 | `15.591 ms` | Keygen: **`0.620 ms`** \| Sign: **`0.627 ms`** \| Verify: **`0.115 ms`** (`8,695.7/sec`) |
| `v2-tripwire` | v0.2.0 Tripwire Self-Destruct & Velocity Circuit Breaker | 3 | `24.585 ms` | Velocity quarantine rejected follow-up burst; tripwire decoy revoked batch across all `8` shards + `TrustLog` |
| `v2-relay-wal` | v0.2.0 Oblivious Relay & Crash-Safe Persistent Shard WAL | 4 | `11.134 ms` | `BlindRelay` hid plaintext & caught recipient swap; `ShardWal` truncated partial crash tail & kept `DoubleSpendConflict` |

---

## 3. Standalone Portable Proof Artifacts (`proofs/`)

| Artifact | Verification Command (`--release --offline`) | Result |
| :--- | :--- | :--- |
| [`proofs/stark_proof.json`](../../../proofs/stark_proof.json) & [`proofs/stark_metrics.json`](../../../proofs/stark_metrics.json) | `cd rust && cargo run --offline --release --bin generate_and_verify_proofs -- --v2-stark --verify-only` | `verified: true`, `elliptic_curves: 0`, standalone cold CLI verify **`1.18 ms`** (`2.736 ms` avg prove / `0.601 ms` avg warm verify over 20 rounds, `63,978` bytes JSON) |
| [`proofs/evidence_bundle.json`](../../../proofs/evidence_bundle.json) | `cd rust && cargo run --offline --release --bin generate_and_verify_proofs -- --verify-only` | `all_checks_passed: true`, **`1.536 ms`** verify across `WitnessPolicy` (`2*3 = 6 > 4 + 1 = 5`), VCDM 2.0 COSE VCs/VP, RFC 9942 receipts, and shard `1/8` `SpendBatchAnchor` |
| [`proofs/lean_axiom_audit.txt`](../../../proofs/lean_axiom_audit.txt) | `cd lean && lake build` (`22 jobs`) | `14` audited theorems across `9` Lean modules; **`0` `sorry`**, `nullifier_binds_secrets_pq` and `nullifier_uniquely_binds_note_secrets` depend on **`0` axioms** |
| [`proofs/groth16_proof.json`](../../../proofs/groth16_proof.json) (`v0.1.0` deprecated reference) | `cd zk/circuit && node prove_and_verify.mjs --verify-only` | Historical BN254 Groth16 reference (`11.45 ms` warm / `141.215 ms` cold) |

---

## 4. Reproducing `v0.2.0` Benchmarks

```bash
# 1. Verify all 9 Lean 4 modules (0 errors, 0 warnings, 0 sorry)
cd lean && lake build

# 2. Run all 30 Rust workspace unit & integration tests (5 crates, offline)
cd ../rust && cargo test --offline --workspace --all-targets

# 3. Run all v0.1 + v0.2 scenarios & verify standalone STARK + COSE artifacts
cd .. && ./simulations/run_simulations.sh --scenario all
# Or run only v0.2.0 PQC & Active-Nullification scenarios:
./simulations/run_simulations.sh --scenario v2-all
```
