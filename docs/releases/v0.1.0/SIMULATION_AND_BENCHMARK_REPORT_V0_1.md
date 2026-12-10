# Torn Note Cryptography (`v0.1.0`) — Simulation & Benchmark Report

This report documents the **real cryptographic proof artifacts**, **5 end-to-end operational scenario suites**, and **measured cross-runtime benchmarks** reproduced against `torn-note-cryptography v0.1.0` on Apple Silicon (`darwin` / `arm64`, Node `v24.5.0`, Rust `cargo --release`, Circom `2.2.3` + `snarkjs`, Lean 4 `v4.36.0`, Java 21 + Gradle `9.2.0`).

> Every metric, public signal, receipt digest, and axiom output in this report was captured directly from running the commands in §7.

---

## 1. End-to-End Verification & Simulation Architecture

```mermaid
flowchart LR
    subgraph Proofs["Portable Proof Artifacts (proofs/)"]
        G16["groth16_proof.json + groth16_public.json\n(BN128 depth=8, pot15)"]
        EVID["evidence_bundle.json\n(VCDM 2.0 + RFC 9942 + SpendBatchAnchor)"]
        LEAN["lean_axiom_audit.txt\n(10 Flagship Theorems, 0 sorryAx)"]
    end

    subgraph Scenarios["5 Real-World Scenario Suites"]
        S1["1. Endpoint Breach\nZero-Utility Compromise"]
        S2["2. Treasury Wire\nNo Blind Signing"]
        S3["3. Rogue Issuer & Fork\n2k > n + f Quorum"]
        S4["4. EUDI / VCDM 2.0\nOffline Tiles & Revoke"]
        S5["5. 8-Shard Spend Storm\n69,527.7 ops/sec + Anchor"]
    end

    S1 --> EVID
    S2 --> EVID
    S3 --> EVID
    S4 --> EVID
    S5 --> EVID
    G16 -->|"zk/circuit/verification_key.json"| VerifyZK["Cold Verify: 141.215 ms\nWarm Verify: 11.45 ms"]
    EVID -->|"cargo run --bin generate_and_verify_proofs -- --verify-only"| VerifyRust["Release Verify: 1.517 ms"]
    LEAN -->|"lake env lean"| VerifyLean["Lean 4 Build: 16 jobs"]
```

---

## 2. Portable Cryptographic Proof Artifacts (`proofs/`)

All generated verification artifacts reside in [`proofs/`](../../../proofs/) and verify standalone without access to private signing keys:

| Artifact | Verification Binary / Command | Measured Verification Time | Key Verified Properties |
| :--- | :--- | :--- | :--- |
| [`proofs/evidence_bundle.json`](../../../proofs/evidence_bundle.json) | `cd rust && cargo run --offline --release --bin generate_and_verify_proofs -- --verify-only` | **`1.517 ms`** (release) / `15.685 ms` (debug) | `WitnessPolicy` (`2*3 = 6 > 4 + 1 = 5`), `DelegationVc` + `BatchManifestVc` COSE_Sign1 + RFC 9942 receipts, `AuthorizationVp` + Track 1 Merkle proof + 3-of-3 Ed25519, shard `1/8` `SpendReceipt`, `SpendBatchAnchor` receipt (`tree_size = 3`), all 6 COSE headers (`tag: 18, alg: -8`) |
| [`proofs/groth16_proof.json`](../../../proofs/groth16_proof.json) & [`proofs/groth16_public.json`](../../../proofs/groth16_public.json) | `cd zk/circuit && node prove_and_verify.mjs --verify-only` against [`zk/circuit/verification_key.json`](../../../zk/circuit/verification_key.json) | **`11.45 ms`** (warm pairing) / **`141.215 ms`** (cold CLI process) | Real BN128 Groth16 proof over `TornNote.circom` (`16,671` non-linear + `4,944` linear constraints, `21,622` wires, depth `8`), `verified = true`, tampered signal check `tamperedSignalRejected = true` |
| [`proofs/lean_axiom_audit.txt`](../../../proofs/lean_axiom_audit.txt) | `cd lean && lake clean && lake build` (`16 jobs`) + `lake env lean` `#print axioms` | Machine-checked kernel | Only standard Lean foundations (`propext`, `Classical.choice`, `Quot.sound`); **`0` `sorryAx`**, and `ZKRelation.nullifier_uniquely_binds_note_secrets` depends on **`0` axioms** |

### 2.1 Verbatim `proofs/groth16_public.json` Signals

Public signal order `[root, batch_id, nullifier, txDigest]`:

```json
[
  "16446113813568148722555747594155326037753902383338372137200258758779355899072",
  "777001",
  "16457810365023607951528309787884641226685741212315840691530642990366338804054",
  "5943874662361758235179470192591892935552202333289582142889015239230603875279"
]
```

### 2.2 Verbatim `proofs/lean_axiom_audit.txt` Excerpt

```text
'TornNoteFormal.Merkle.encodeTuple_injective' depends on axioms: [propext, Classical.choice, Quot.sound]
'TornNoteFormal.Merkle.odd_leaf_duplication_root_collision' depends on axioms: [propext, Quot.sound]
'TornNoteFormal.Authorization.strict_subset_insufficiency' depends on axioms: [propext, Classical.choice, Quot.sound]
'TornNoteFormal.Authorization.no_out_of_inventory_fabrication' depends on axioms: [propext, Classical.choice, Quot.sound]
'TornNoteFormal.SpendStateMachine.reachable_store_invariant' depends on axioms: [propext, Quot.sound]
'TornNoteFormal.ZKRelation.nullifier_uniquely_binds_note_secrets' does not depend on any axioms
'TornNoteFormal.ShamirGF256.shamir_two_of_three_perfect_secrecy' depends on axioms: [propext]
'TornNoteFormal.TrustLog.consistency_proof_sound' depends on axioms: [propext, Classical.choice, Quot.sound]
'TornNoteFormal.TrustLog.witness_quorum_anti_equivocation' depends on axioms: [propext, Classical.choice, Quot.sound]
'TornNoteFormal.TrustLog.delegation_quota_invariant' depends on axioms: [propext, Classical.choice, Quot.sound]
```

---

## 3. Real-World Scenario Suites (`--release`)

Implemented in [`rust/vc-envelope/tests/real_world_scenarios.rs`](../../../rust/vc-envelope/tests/real_world_scenarios.rs), [`rust/vc-envelope/src/bin/simulate.rs`](../../../rust/vc-envelope/src/bin/simulate.rs), and [`node/real-world-scenarios.test.js`](../../../implementations/node/real-world-scenarios.test.js).

```mermaid
sequenceDiagram
    autonumber
    participant M as Attacker / Coordinator
    participant Log as TrustLog + 4 Witnesses (k=3, f=1)
    participant Ver as OpenID4VP Verifier
    participant Mesh as 8-Shard Nullifier Registry

    Note over M,Mesh: Scenario 1 — Pre-Spend Master Theft -> MITM -> Honest Spend -> Post-Spend Scrape
    M->>Ver: Submit stolen master sig alone
    Ver-->>M: Reject (VcError::InvalidInnerProof)
    Ver->>Mesh: Honest 3-of-3 VP spend on Shard 1
    Mesh-->>Ver: Signed SpendReceipt (eta committed)
    M->>Ver: Scrape (skA, skB) post-spend, re-sign evil tx
    Ver->>Mesh: Attempt second commit of same eta
    Mesh-->>Ver: 409 DoubleSpendConflict

    Note over M,Mesh: Scenario 3 — Rogue Batch Quota & Byzantine Witness Fork
    M->>Log: Append batch_seq = max_batches
    Log-->>M: Reject (PolicyError::BatchQuotaExceeded)
    M->>Log: Equivocate conflicting root at tree_size=N
    Log-->>M: WitnessError::Conflict409 (2k=6 > n+f=5)
```

### Measured Scenario Execution Latency (`cargo run --offline --release --bin simulate -- --scenario all --storm-count 512`)

| Scenario | Assertions Verified | Elapsed Time (`--release`) | Outcome / Key Invariant |
| :--- | :---: | :---: | :--- |
| **1. AI-Accelerated Endpoint Breach** | 4 | **`9.506 ms`** | Pre-spend `master` theft rejected; MITM payload substitution rejected; honest spend committed on shard `1`; post-spend `(skA, skB)` scrape rejected with `409 DoubleSpendConflict` |
| **2. Cross-Device "No Blind Signing" Treasury** | 2 | **`2.341 ms`** | Half A signed `US89-SUPPLIER-4821`; coordinator swapped `US89-ATTACKER-9137` on Half B -> rejected pre-spend (`commitCount = 0`) |
| **3. Rogue Issuer & Byzantine Witness Fork** | 2 | **`1.794 ms`** | `batch_seq = 2 == max_batches` rejected (`BatchQuotaExceeded`); conflicting witness checkpoint at same `tree_size` rejected with `Conflict409` (`2k = 6 > n + f = 5`) |
| **4. EUDI / W3C VCDM 2.0 Offline Wallet & Revocation** | 2 | **`3.583 ms`** | Verified `AuthorizationVp` offline using cached `2` C2SP tile hashes; emergency `RevocationEvent` (`epoch 1 -> 2`) rejected subsequent spend (`VcError::Revoked`) |
| **5. 8-Shard Concurrent Spend Storm (1,536 ops, 8 threads)** | 3 | **`46.759 ms`** | `512` atomic commits + `512` idempotent retries + `512` `409` conflicts across `8/8` shards + `8` RFC 9942 `SpendBatchAnchor` logs — **`69,527.7 nullifier ops/sec`** |

---

## 4. Groth16 ZK-SNARK Setup & Proving Benchmarks

Circuit: [`zk/circuit/TornNote.circom`](../../../zk/circuit/TornNote.circom) (`depth = 8`, `256` leaves, `16,671` non-linear constraints, `4,944` linear constraints, `21,622` wires).

| Phase / Operation | Tool (`snarkjs` + `circom` 2.2.3) | Measured Time |
| :--- | :--- | :---: |
| Powers of Tau (`pot15 new bn128 15`) | `setup_groth16.mjs` | `827.1 ms` |
| Phase 1 Contribution (`powersoftau contribute`) | `setup_groth16.mjs` | `17,966.2 ms` |
| Phase 2 Prepare (`powersoftau prepare phase2`) | `setup_groth16.mjs` | `337,973.8 ms` |
| Circuit Setup (`groth16 setup`) | `setup_groth16.mjs` | `12,249.1 ms` |
| Phase 2 ZKey Contribute (`zkey contribute`) | `setup_groth16.mjs` | `4,171.6 ms` |
| Export Verification Key | `zk/circuit/verification_key.json` | `235.1 ms` |
| **WASM Witness Calculation** | `prove_and_verify.mjs` | **`177.416 ms`** |
| **Groth16 Proof Generation (`prove`)** | `prove_and_verify.mjs` | **`1,214.333 ms`** |
| **Groth16 Verification (warm BN128 curve)** | `prove_and_verify.mjs` | **`11.45 ms`** |
| **Groth16 Verification (cold standalone `--verify-only`)** | `npm run verify-proof` | **`141.215 ms`** |

---

## 5. Node.js Core & Identity Vault Microbenchmarks

Measured via `node benchmark.js` (`500` rounds) and `node identity-vault-benchmark.js` (`300` iterations, `512`-byte payload, `2-of-3` threshold):

| Benchmark | Mean Time / Op | Throughput (ops/sec) | Notes |
| :--- | :---: | :---: | :--- |
| `node/benchmark.js` — Ed25519 Authorize (`3` signatures) | `0.141 ms` | `7,092.4 tx/sec` | `192` signature bytes |
| `node/benchmark.js` — Ed25519 Verify (Merkle + 3-of-3) | `0.4825 ms` | `2,072.4 tx/sec` | Includes Track 1 Merkle proof |
| `node/benchmark.js` — P-256 Authorize (`3` signatures) | `0.1558 ms` | `6,419.2 tx/sec` | `213` signature bytes |
| `node/benchmark.js` — P-256 Verify (Merkle + 3-of-3) | `0.6975 ms` | `1,433.8 tx/sec` | Includes Track 1 Merkle proof |
| `identity-vault` — Baseline AES-GCM + Local KEK E2E | `0.0436 ms` | `22,933 ops/sec` | Single KEK (non-threshold baseline) |
| `identity-vault` — Torn Note 2-of-3 Bound Shamir Encrypt+Split+Enroll | `0.3109 ms` | `3,216 ops/sec` | AES-256-GCM + GF(256) Shamir |
| `identity-vault` — Torn Note 2-of-3 Verify+Recover+Decrypt | `0.4968 ms` | `2,013 ops/sec` | Verified enrolled signatures + Lagrange |
| `identity-vault` — Torn Note 2-of-3 Full E2E | `0.8668 ms` | `1,154 ops/sec` | Encrypt + sign + recover + decrypt |

---

## 6. Cross-Runtime Verification Matrix

| Component | Command | Latest Result |
| :--- | :--- | :--- |
| **Lean 4 Formal Suite** | `cd lean && lake clean && lake build` | Build completed (`16 jobs`), `0 sorry`, standard axioms verified in `proofs/lean_axiom_audit.txt` |
| **Rust 3-Crate Workspace** | `cd rust && cargo test --offline --workspace --all-targets` | `21` integration tests passed (`3` nullifier-registry, `6` trust-log, `7` vc+vp, `5` real-world scenarios) |
| **Rust Offline Evidence Bundle** | `cd rust && cargo run --offline --bin generate_and_verify_proofs -- --verify-only` | `all_checks_passed: true` (`7` check stages, `0` private keys required) |
| **Node.js Core, Vault & Scenarios** | `cd node && npm test` | `54/54` tests passed (`0` failed, `0` skipped) |
| **Circom Adversarial & Diff Harness** | `cd zk/circuit && npm test` | `PASS`: `256` positive witnesses, `16` adversarial witnesses rejected, `10,000` differential vectors |
| **Groth16 Real Proof Verify** | `cd zk/circuit && npm run verify-proof` | `verified: true` (`4` BN128 public signals) |
| **Java Core & Identity Wallet** | `cd java && gradle clean test :business-identity-wallet:test` | `BUILD SUCCESSFUL`: `4/4` core passed; `27` passed / `6` skipped in `business-identity-wallet` (`MongoPersistenceIntegrationTest` skips without external `MONGODB_TEST_URI`) |

---

## 7. Quick Reproduction Commands

```bash
# 1. Run all 5 interactive simulations + Node benchmarks + offline Rust & Groth16 verifiers
./simulations/run_simulations.sh --scenario all

# Or run a single scenario interactively:
./simulations/run_simulations.sh --scenario breach
./simulations/run_simulations.sh --scenario treasury
./simulations/run_simulations.sh --scenario byzantine
./simulations/run_simulations.sh --scenario wallet
./simulations/run_simulations.sh --scenario storm

# 2. Verify standalone artifacts from scratch
cd rust && cargo run --offline --release --bin generate_and_verify_proofs -- --verify-only
cd ../zk/circuit && npm run verify-proof
```
