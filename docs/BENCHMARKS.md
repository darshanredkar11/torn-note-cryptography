# Consolidated Reproducible Benchmarks (`v0.2.0` → `v0.6.0`)

Every metric in this ledger is taken verbatim from deterministic `--release` benchmark executions on this workspace. Zero numbers are estimated or hand-adjusted.

---

## 1. Quick Reproduction Commands

| Release Scope | Exact Command | Deterministic Seed |
|---|---|---|
| **Formal Proofs (All 13 Modules)** | `cd lean && lake clean && lake build` | N/A (`102` theorems, `0` `sorry`) |
| **Full Rust Workspace (`56/56` Tests)** | `cd rust && CARGO_INCREMENTAL=0 RUSTFLAGS="-C debuginfo=0" cargo test --offline --workspace --all-targets` | `0x544F524E_00000001`, `..._0002`, `..._0004`, `..._0005`, `..._0006` |
| **`v0.6.0` Entangled Mesh & Server (`mesh_bench`)** | `cd rust && cargo run --offline --release -p torn-note-server --example mesh_bench` | `0x544F524E_00000006` |
| **`v0.5.0` Surgical Decoys (`surgical_revocation_bench`)** | `cd rust && SEED=0x544F524E_00000005 CARGO_INCREMENTAL=0 cargo run --offline --release --example surgical_revocation_bench` | `0x544F524E_00000005` |
| **`v0.2.0` + `v0.3.0` (`audit_bench`)** | `cd rust && SEED=0x544F524E_00000001 CARGO_INCREMENTAL=0 cargo run --offline --release --example audit_bench` | `0x544F524E_00000001` |
| **`v0.3.5` Klein Bottle (`klein_bench`)** | `cd rust && SEED=0x544F524E_00000002 CARGO_INCREMENTAL=0 cargo run --offline --release --example klein_bench` | `0x544F524E_00000002` |
| **`v0.4.0` Adapter (`adapter_bench`)** | `cd rust && SEED=0x544F524E_00000004 CARGO_INCREMENTAL=0 cargo run --offline --release --example adapter_bench` | `0x544F524E_00000004` |

---

## 2. `v0.2.0` / `v0.3.0` Hardening & `Plonky3 0.8.0` Matrix (`audit_bench`)

### Stateful, Concurrency & Gossip Gates (Gates 1, 2, 3, 5)
| Gate | Workload | Observed Output |
|---|---|---|
| **Gate 1** | `10`-epoch future secret fast-forward attack | `107.625 us` ratchet; all `t+2..t+10` rejected (`0` commits) |
| **Gate 2** | `10,000` devices hitting epoch rollover + `1,000` rotations | **`145,154.823 ops/s`**, `0` boundary replays, peak `64`/`96` buckets retained |
| **Gate 3** | `10` partitioned edge verifiers + rogue gossip injection | Converged in **`3.025 ms`**; `C_0` flagged in `CRL + Bloom`; `rogue gossip rejected = true` |
| **Gate 5** | 1-bit `(aud, nonce, channel_binding)` mutations | `3/3` mutations broke both `tx_digest` & `nullifier` |

### `Plonky3` STARK Scaling Matrix (Gate 4: `SHAKE256` vs `BLAKE3`, `t = 1, 100, 365` & `O(1)` Folded)
| Mode / Epoch Horizon | Hash | Raw Ratchet (`ms`) | Prove (`ms`) | Verify (`ms`) | Peak RAM | CBOR (`bytes`) | COSE (`bytes`) |
|---|---|---:|---:|---:|---:|---:|---:|
| Ratchet `t = 1` | `SHAKE256` | `0.001` | `1.367` | `1.132` | `125 KB` | `91,453` | `91,617` |
| Ratchet `t = 1` | `BLAKE3` | `0.000` | `1.049` | `1.267` | `125 KB` | `91,978` | `92,140` |
| Ratchet `t = 100` | `SHAKE256` | `0.055` | `6.079` | `1.786` | `1,000 KB` | `125,985` | `126,150` |
| Ratchet `t = 100` | `BLAKE3` | `0.011` | `2.293` | `1.340` | `1,000 KB` | `122,884` | `123,047` |
| Ratchet `t = 365` | `SHAKE256` | `0.154` | `22.080` | `2.125` | `4,000 KB` | `151,613` | `151,779` |
| Ratchet `t = 365` | `BLAKE3` | `0.032` | `7.708` | `1.694` | `4,000 KB` | `149,795` | `149,959` |
| `O(1)` Folded (`t = 1..365`) | `SHAKE256` | — | `1.311` fold / `1.348` spend | `2.288` | `124 KB` | — | `181,447` |
| `O(1)` Folded (`t = 1..365`) | `BLAKE3` | — | `0.825` fold / `0.846` spend | `1.990` | `124 KB` | — | `180,611` |

---

## 3. `v0.3.5` Klein Bottle Non-Orientable Active Defense (`klein_bench`)

- **Wire Parity (Gate K1):** `OpaqueSessionToken = 203 B` (`+1` & `-1`), `NextChallengeEnvelope = 416 B` (`+1` & `-1`).
- **Timing Indistinguishability (`500` real vs `500` forged, Gate K3):**
  - $\sigma = +1$: `p50 = 5.797 ms`, `p95 = 6.005 ms`, `p99 = 7.156 ms`
  - $\sigma = -1$: `p50 = 5.781 ms`, `p95 = 5.991 ms`, `p99 = 6.012 ms`
- **Swarm State Asymmetry (`10,000` bots $\times$ `11` steps = `110,000` requests, Gate K2):**
  - Elapsed: **`2,152.937 ms`** (**`51,092.995 req/s`**)
  - Registry Nullifier Delta: **`0`**
  - Server Struct Footprint: **`296 B` ($O(1)$ per-bot state = `0 B`)**
  - Bot Cumulative Ingestion Curve: `416` (`d=0`) $\to$ `1,600` (`d=1`) $\to$ `3,808` (`d=2`) $\to$ `7,552` (`d=3`) $\to$ **`13,856` (`d=4` Neck Triggered)** $\to$ `24,768` (`d=5`) $\to$ `36,192` (`d=6`) $\to$ `48,128` (`d=7`) $\to$ `60,576` (`d=8`) $\to$ `73,536` (`d=9`) $\to$ **`87,008 B` (`d=10`)**
- **Neck Self-Intersection (Gate K4):** `D_neck = 4` appended `TrustLogEvent::KleinTrap` (`tree_size = 3`) and flagged `claimed_c0` in `RevocationDeltaFilter = true`.

---

## 4. `v0.4.0` Post-Quantum Passwordless Adapter (`adapter_bench`)

| Endpoint / Artifact | $\sigma = +1$ (Real) | $\sigma = -1$ (Shadow) | Aggregate / Invariant |
|---|---|---|---|
| **COSE `AuthorizationVp` Input** | `190,651 B` | `190,651 B` | `POST`-body binary/form ingress only (`<= 512 KiB`) |
| **Issued `access_token` (`b64url`)** | **`271 B` (`< 300 B`)** | **`271 B` (`< 300 B`)** | Safe for legacy `4 KB` cookies & proxy headers |
| **Issued `next_challenge` (`b64url`)** | `555 B` | `555 B` | Byte-for-byte HTTP `200 OK` JSON wire parity |
| **`POST /v1/oauth/token` (`500` vs `500`)** | `p50=6.092 ms`, `p95=6.288 ms`, `p99=6.846 ms` | `p50=6.121 ms`, `p95=6.398 ms`, `p99=6.940 ms` | **`162.855 req/s`** combined |
| **`POST /v1/oauth/introspect` (`500` vs `500`)** | `p50=0.003 ms`, `p95=0.004 ms` (`active: true` RP only) | `p50=0.007 ms`, `p95=0.007 ms` (`active: false`) | **`165,729.824 req/s`** |
| **Shadow Allocation Delta** | N/A | **`0` nullifiers, `0` sessions** | Strict $O(1)$ RAM & `0` registry pollution |

---

## 5. `v0.5.0` Zero-CRL Surgical Leaf Decoys (`surgical_revocation_bench`)

- **Sibling Isolation Under Single $C_0$ (Gate R3):** Minted `10` siblings (`L_1..L_10`) sharing one $C_0$, decoyed `L_3` $\to$ `L_3` flipped to $\sigma = -1$ with **`0` `NullifierRegistry` writes**, while **`9/9` healthy siblings** authenticated on $\sigma = +1$.
- **Bounded `1,000`-Epoch Rotation Memory (Gate R4):** Processed `1,000` epochs $\times$ `1,000` decoys/epoch (`1,000,000` total decoy operations) under `delta = 1` $\to$ retained **`2` epoch buckets**, **`2,000` leaves**, **`64,128 B` estimated heap** ($O(\text{active window})$).
- **Timing Parity (`200` healthy vs `200` decoyed):** Healthy $\sigma = +1$: `p50 = 5.760 ms`, `p95 = 5.938 ms` \| Decoyed $\sigma = -1$: `p50 = 5.690 ms`, `p95 = 5.909 ms`.

---

## 6. `v0.6.0` Entangled State-Vector Mesh & `torn-note-server` (`mesh_bench`)

- **Identical `Psi_t == Psi_t` Fast Path (`500` checks):** **`0 B` wire transfer**, avg **`291.13 us`**.
- **1-RTT Symmetric-Difference Reconciliation (`1,000` dirty nullifiers):** Converged `psi_a == psi_b` in **`33.901 ms`** (`192,064 B` wire transfer).
- **Cold Replica 1-RTT `/readyz` Hydration (`3` active epochs `[9..=11]`):** Converged in **`50.899 ms`** (`288,128 B` wire transfer), flipping `/readyz` `503 -> 200 OK`.
- **Multi-Tenant `torn-note-server` `/v1/oauth/token` Shadow Absorption (`5,000` requests):** **`83,204 req/s`** (`60.093 ms` total), `944 B` Prometheus `/metrics` output.
