# Torn Note Cryptography (`v1.0.0` GA)

> **Post-Quantum Passwordless Authorization, Klein Bottle Active Defense, Zero-CRL Surgical Leaf Decoys, Entangled Mesh Proxy & Single-Core Multi-Language SDKs**  
> **Verified GA Baseline:** `59/59` Rust workspace tests (`9` crates, `0` warnings) · `102` Lean 4 theorems across `13` modules (`30` Lake jobs, `0` `sorry`, `0` custom axioms) · `54/54` Node.js tests · Frozen `v1` Wire Contract ([`docs/WIRE_CONTRACT_V1.md`](docs/WIRE_CONTRACT_V1.md)).

**Torn Note** assumes attackers *already* breached endpoints, scraped RAM, hijacked coordinator relays, compromised delegated KMS keys, and deployed autonomous AI probing bots—and engineers every cryptographic transition so stolen secrets collapse into worthless, self-incriminating data.

---

## Deploy in 60 Seconds

Choose your deployment pattern from [`deploy/`](deploy/Dockerfile):

```sh
# 1. Multi-stage distroless non-root container (gcr.io/distroless/cc-debian12:nonroot)
docker build -f deploy/Dockerfile -t torn-note-server:1.0.0 .

# 2. Production Kubernetes Helm Chart (/healthz + /readyz + Headless DNS SRV + Vault CSI + ServiceMonitor)
helm upgrade --install torn-note deploy/helm/torn-note-server -n auth --create-namespace

# 3. Drop-in Envoy ext_authz Sidecar in front of legacy upstream HTTP apps
docker compose -f deploy/envoy/docker-compose.envoy.yml up
```

---

## Single-Core SDKs (`rust/sdk-core/` + `sdks/`)

Every client SDK wraps one audited cryptographic core ([`rust/sdk-core/`](rust/sdk-core/)) sharing frozen `v1` golden vectors ([`spec/v1-golden-vectors.json`](spec/v1-golden-vectors.json)):

| Platform | Package / Binding | Quickstart / Entry Point |
|---|---|---|
| **Browser & Node.js (WASM / TS)** | [`@torn-note/sdk`](sdks/wasm/package.json) | `buildRfc8693TokenExchangeBody`, `exchangeTokenOverPostBody` |
| **Swift (iOS / macOS)** | [`TornNoteSdk.swift`](sdks/uniffi/swift/TornNoteSdk.swift) | `TornNoteSdk.enrollDevice`, `advanceEpoch`, `mintSinglePassVp` via C-ABI / [`torn_note_sdk.udl`](sdks/uniffi/torn_note_sdk.udl) |
| **Kotlin (Android / JVM)** | [`TornNoteSdk.kt`](sdks/uniffi/kotlin/TornNoteSdk.kt) | JNA / UniFFI bridge over `libtorn_note_sdk_core` |
| **Python (`ctypes`)** | [`torn_note_sdk.py`](sdks/uniffi/python/torn_note_sdk.py) | `TornNoteSdk(".../libtorn_note_sdk_core.dylib")` |
| **Java 22+ FFM & Spring Boot** | [`TornNoteClient.java`](sdks/java/src/main/java/io/tornnote/sdk/TornNoteClient.java) & [`TornNoteAuthFilter.java`](sdks/java/src/main/java/io/tornnote/sdk/TornNoteAuthFilter.java) | Java FFM downcalls + Spring `OncePerRequestFilter` RFC 7662 introspection |

See [`sdks/README.md`](sdks/README.md) and [`docs/WIRE_CONTRACT_V1.md`](docs/WIRE_CONTRACT_V1.md) for full details.

---

## Start By Role

| Role | Entry Point | Focus |
|---|---|---|
| **Developer** | [`docs/guides/DEVELOPERS.md`](docs/guides/DEVELOPERS.md) | Drop-in RFC 8693 / RFC 7662 / RFC 9964 OAuth integration (`POST /v1/oauth/token`, `/v1/oauth/introspect`, Spring/Node snippets) |
| **DevOps / Platform** | [`docs/guides/DEVOPS.md`](docs/guides/DEVOPS.md) | Distroless Docker, Helm Chart (`/readyz` hydration + Headless SRV), Envoy `ext_authz`, zero-downtime `K_trap` rotation |
| **SRE / SecOps** | [`docs/guides/SRE.md`](docs/guides/SRE.md) | Prometheus `/metrics` + `ServiceMonitor`, SIEM `/admin/v1/siem`, Zero-CRL surgical decoy runbook (`POST /admin/v1/decoy-leaf`) |
| **CTO / CISO** | [`docs/guides/CTO_EXECUTIVE_BRIEF.md`](docs/guides/CTO_EXECUTIVE_BRIEF.md) | Bot/WAF cost containment (`296 B` server RAM vs `87,008 B`), PQ posture, 13-module Lean 4 assurance, phased rollout |

---

## Release Timeline (`v0.1.0` → `v1.0.0` GA)

| Release | Milestone | Proof & Gate Status | Spec |
|---|---|---|---|
| **`v1.0.0` GA** | **Frozen `v1` Wire Contract, Production Packaging & Single-Core SDKs:** Distroless Dockerfile, Helm Chart (Headless SRV + Vault CSI + `ServiceMonitor`), Envoy `ext_authz`, `torn-note-sdk-core` C-ABI/UniFFI + WASM, Swift, Kotlin, Python & Java 22 FFM / Spring Boot SDKs | **Gates G1–G4 PASS** (`SEED=0x544F524E_00001000`, `59/59` Rust tests, `0` warnings) | [`WIRE_CONTRACT_V1.md`](docs/WIRE_CONTRACT_V1.md) & [`sdks/README.md`](sdks/README.md) |
| **`v0.6.0`** | **Entangled Mesh & `torn-note-server` Proxy:** XOR-metric discovery, Klein single-pass peer admission, 32 B $\Psi_t$, 1-RTT `/readyz` hydration (`503` $\to$ `200`), multi-tenancy, zero-downtime `KeyRing`, `/metrics` & SIEM | **Gates M1–M4 PASS** (`SEED=0x544F524E_00000006`) · **Gate M5 PASS** ([`EntangledMesh.lean`](lean/TornNoteFormal/EntangledMesh.lean)) | [`ENTANGLED_MESH_SERVER.md`](docs/ENTANGLED_MESH_SERVER.md) |
| **`v0.5.0`** | **Zero-CRL Surgical Leaf Decoys:** Address-blind `LeafAddress`, single-pass TTL (`1`), epoch-bounded `SurgicalDecoyTable` flipping only compromised leaves onto $\sigma = -1$ without touching `C_0` or healthy siblings | **Gates R1–R4 PASS** (`SEED=0x544F524E_00000005`) · **Gate R5 PASS** ([`SurgicalRevocation.lean`](lean/TornNoteFormal/SurgicalRevocation.lean)) | [`SURGICAL_LEAF_DECOY_REVOCATION.md`](docs/SURGICAL_LEAF_DECOY_REVOCATION.md) |
| **`v0.4.0`** | **Post-Quantum Passwordless Adapter (`torn-note-adapter`):** RFC 8693 Token Exchange + RFC 7662 Introspection + RFC 9964 `AKP` JWKS isolation; projects `190,651 B` COSE VPs into header-safe `271 B` Bearer tokens (`HTTP 200 OK` across `+1`/`-1`) | **Gates A1–A4 PASS** (`SEED=0x544F524E_00000004`) · **Gate A5 PASS** ([`PasswordlessAdapter.lean`](lean/TornNoteFormal/PasswordlessAdapter.lean)) | [`POST_QUANTUM_PASSWORDLESS_ADAPTER.md`](docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md) |
| **`v0.3.5`** | **Klein Bottle State Machine:** Non-orientable $\sigma \in \{+1, -1\}$ transition function eliminating `401/403` & timing oracles; `296 B` stateless $O(1)$ server vs `87,008 B` bot labyrinth; `D_neck = 4` `TrustLog` + Delta CRL block | **Gates K1–K4 PASS** (`SEED=0x544F524E_00000002`) · **Gate K5 PASS** ([`KleinBottle.lean`](lean/TornNoteFormal/KleinBottle.lean)) | [`KLEIN_BOTTLE_STATE_MACHINE.md`](docs/KLEIN_BOTTLE_STATE_MACHINE.md) |
| **`v0.3.0`** | **Zero-Handshake Multi-Epoch Offline PQC (`Plonky3 0.8.0`):** Sound `TornNoteRatchetAir` + $O(1)$ folded `EpochStepAir` / `SpendStepAir` over `KoalaBear` `Poseidon2` (`BLAKE3` & `SHAKE256`); zero-trace bypass eliminated | **Gate 4 PASS** (`40/40` workspace tests, `zero-trace = false`) | [`v0.3.0-plonky3-offline-pqc.md`](docs/releases/v0.3.0-plonky3-offline-pqc.md) |
| **`v0.2.0`** | **Adversarial Hardening & Curve-Free PQC Foundation:** Epoch-window ring eviction, `EpochGate`, Ed25519 CRDT gossip + Delta CRL/Bloom, mandatory `(aud, nonce, channel_binding)` AiTM defense, `HybridPq`, tripwires, `BlindRelay`, `ShardWal` | **Gates 1–3 & 5 PASS** (`SEED=0x544F524E_00000001`) · `9` Lean 4 modules | [`v0.2.0-hardening.md`](docs/releases/v0.2.0-hardening.md) |
| **`v0.1.0`** | **Classical Core & Cross-Runtime Baseline:** 3-of-3 split custody, `TrustLog` ($2k > n + f$), `NullifierRegistry`, `OpenID4VP` COSE, locked to [`vectors/v1_golden.json`](vectors/v1_golden.json) | `6` baseline Lean 4 modules (`5` spec bugs caught) | [`docs/releases/v0.1.0/`](docs/releases/v0.1.0/RESEARCH_WHITEPAPER_V0_1.md) |

---

## How It Works With OAuth (No Per-Request Token Bloat)

Torn Note does **not** run a STARK proof or mutate `NullifierRegistry` on every ordinary API request:

- **Tier 1 — Login & Refresh Replacement:** Burns `1` Torn Note leaf at login and every 5–15 min session refresh via RFC 8693 (`POST /v1/oauth/token`), eliminating static OAuth refresh tokens.
- **Tier 2 — 99% of Normal API Calls:** Downstream microservices reuse the compact `271 B` (`< 300 B`) OAuth Access Token verified via fast RFC 7662 introspection (`165,729.824 req/s`, zero STARK proving, zero `NullifierRegistry` writes).
- **Tier 3 — High-Risk Step-Up Actions:** Sensitive mutations burn `1` extra Torn Note leaf bound to that exact transaction and TLS channel.

---

## Verified Proof & `--release` Benchmark Snapshot

All metrics below are reproduced verbatim by running `audit_bench`, `klein_bench`, `adapter_bench`, `surgical_revocation_bench`, `cargo test`, and `lake build` on this workspace:

| Layer / Runner | Exact Verified Numbers |
|---|---|
| **Lean 4 Formal Suite** | **`102` theorems**, **`13` modules**, **`30` Lake jobs**, **`0` `sorry`s**, **`0` custom axioms** (`propext`, `Classical.choice`, `Quot.sound`, `bv_decide` LRAT) |
| **Rust Workspace Tests** | **`59/59` tests passing** (`9` crates: `sdk-core`, `server`, `mesh`, `adapter`, `trust-log`, `nullifier-registry`, `vc-envelope`, `zk-stark`, `oblivious-relay`) |
| **`v1.0.0` GA Wire & SDK (`ga_v1_gates`)** | **Frozen Golden Vectors (`SEED=0x544F524E_00001000`):** `BLAKE3` (`192,470 B` VP) & `SHAKE256` (`191,784 B` VP) $\to$ `271 B` (`203 B` CBOR) token + `555 B` (`416 B` CBOR) challenge \| **FFI / C-ABI** verified across Rust & Python `ctypes` |
| **`v0.6.0` Mesh & Proxy (`mesh_bench`)** | **Identical $\Psi_t$ check:** **`0 B` transfer**, `291.13 us` \| **`1,000`-delta 1-RTT sync:** `33.901 ms` (`192,064 B`)<br>**Cold `/readyz` hydration (`3` epochs):** **`50.899 ms`** (`288,128 B`) \| **`torn-note-server` shadow soak:** **`83,204 req/s`** (`5,000` reqs in `60.093 ms`) |
| **`v0.2.0` Rollover & Gossip (`audit_bench`)** | **`145,154.823 ops/s`** rollover across `10,000` devices (`0` boundary replays, peak `64`/`96` buckets); `10`-edge partition convergence in **`3.025 ms`**; `107.625 us` future ratchet blocked (`0` commits) |
| **`v0.3.0` `Plonky3` AIR (`audit_bench`)** | **Unfolded `t = 365`:** `BLAKE3` `7.708 ms` prove / `1.694 ms` verify (`149,959 B` COSE); `SHAKE256` `22.080 ms` prove / `2.125 ms` verify (`151,779 B` COSE)<br>**`O(1)` Folded (`t = 1..365`, `124 KB` RAM):** `BLAKE3` `0.825 ms` fold / `0.846 ms` spend prove / `1.990 ms` verify (`180,611 B`); `SHAKE256` `1.311 ms` fold / `1.348 ms` spend prove / `2.288 ms` verify (`181,447 B`) |
| **`v0.3.5` Klein Bottle (`klein_bench`)** | **Timing (`500` vs `500`):** $\sigma = +1$ `p50=5.797 ms` (`p95=6.005 ms`, `p99=7.156 ms`) vs $\sigma = -1$ `p50=5.781 ms` (`p95=5.991 ms`, `p99=6.012 ms`)<br>**Swarm (`10,000` bots $\times$ `11` steps):** `51,092.995 req/s` (`2,152.937 ms`), `0` nullifier writes, **`296 B`** server struct vs **`87,008 B`** cumulative bot payload |
| **`v0.4.0` Adapter (`adapter_bench`)** | **`POST /v1/oauth/token` (`500` vs `500`):** **`162.855 req/s`** ($\sigma = +1$ `p50=6.092 ms` vs $\sigma = -1$ `p50=6.121 ms`), `190,651 B` COSE VP $\to$ **`271 B`** (`< 300 B`) Bearer token + `555 B` challenge<br>**`POST /v1/oauth/introspect`:** **`165,729.824 req/s`** (`p50=0.003 ms` vs `0.007 ms`), `-1` delta = `(0, 0)` |
| **`v0.5.0` Surgical Decoys (`surgical_revocation_bench`)** | **Siblings (`10` under one `C_0`):** `L_3` decoyed (`0` registry writes) \| **`9/9` healthy siblings passed `+1`**<br>**Eviction (`1,000` epochs $\times$ `1,000` decoys = `1,000,000` ops):** **`2` buckets**, `2,000` leaves, **`64,128 B` heap** \| **Timing (`200` vs `200`):** healthy `p50=5.760 ms` vs decoyed `p50=5.690 ms` |

---

## Quick-Start Verification Commands

```sh
# 1. Clean from-scratch Lean 4 formal proof build (13 modules, 102 theorems, 0 sorry)
cd lean && lake clean && lake build

# 2. Full offline Rust workspace regression + GA Gates G1-G4 (59 tests across 9 crates)
cd rust && CARGO_INCREMENTAL=0 RUSTFLAGS="-C debuginfo=0" cargo test --offline --workspace --all-targets

# 3. Regenerate deterministic v1.0.0 GA golden vectors & run all --release benchmark suites
cd rust && cargo run --offline --release -p torn-note-sdk-core --bin gen_v1_golden
cd rust && SEED=0x544F524E_00000001 CARGO_INCREMENTAL=0 cargo run --offline --release --example audit_bench
cd rust && SEED=0x544F524E_00000002 CARGO_INCREMENTAL=0 cargo run --offline --release --example klein_bench
cd rust && SEED=0x544F524E_00000004 CARGO_INCREMENTAL=0 cargo run --offline --release --example adapter_bench
cd rust && SEED=0x544F524E_00000005 CARGO_INCREMENTAL=0 cargo run --offline --release --example surgical_revocation_bench
cd rust && SEED=0x544F524E_00000006 CARGO_INCREMENTAL=0 cargo run --offline --release -p torn-note-server --example mesh_bench

# 4. Run Node.js, Java & Next.js static showcase verification
cd implementations/node && npm test
cd implementations/java && gradle test :business-identity-wallet:test
cd showcase && npm run artifacts && npm run typecheck && npm run build
```

---

## Repository Structure

```text
torn-note-cryptography/
├── CHANGELOG.md                           # Keep a Changelog history (v0.1.0 -> v1.0.0 GA)
├── deploy/                                # v1.0.0 GA packaging: distroless Dockerfile, Helm Chart, Envoy ext_authz
├── sdks/                                  # v1.0.0 GA client bindings: WASM/TS, UniFFI/C-ABI (Swift/Kotlin/Python), Java/Spring
├── spec/v1-golden-vectors.json            # Frozen v1.0.0 BLAKE3 + SHAKE256 golden vectors (SEED=0x544F524E_00001000)
├── docs/
│   ├── README.md                          # Role & release-wise navigation table
│   ├── WIRE_CONTRACT_V1.md                # Frozen v1.0.0 CBOR/COSE & HTTP/OAuth 2.0 specification
│   ├── BENCHMARKS.md                      # Consolidated --release benchmark ledger
│   ├── ENTANGLED_MESH_SERVER.md           # v0.6.0 torn-note-mesh & torn-note-server spec
│   ├── SURGICAL_LEAF_DECOY_REVOCATION.md  # v0.5.0 Zero-CRL surgical leaf decoys & Gate R5 spec
│   ├── POST_QUANTUM_PASSWORDLESS_ADAPTER.md # v0.4.0 RFC 8693 / 7662 / 9964 sidecar spec
│   ├── KLEIN_BOTTLE_STATE_MACHINE.md      # v0.3.5 non-orientable active defense spec
│   ├── guides/                            # Role onboarding (DEVELOPERS, DEVOPS, SRE, CTO)
│   ├── releases/                          # Per-release specs (v0.1.0, v0.2.0, v0.3.0)
│   └── core/                              # Timeless architecture, math & enterprise blueprints
├── lean/TornNoteFormal/                   # 13 Lean 4 modules (102 theorems, 0 sorry)
├── rust/
│   ├── sdk-core/                          # v1.0.0 GA audited client facade & C-ABI / UniFFI boundary
│   ├── server/                            # v0.6.0 deployable multi-tenant proxy, KeyRing, /metrics & SIEM
│   ├── mesh/                              # v0.6.0 XOR discovery, Klein admission, Psi_t & 1-RTT sync
│   ├── adapter/                           # v0.4.0 PQC passwordless OIDC / OAuth 2.0 sidecar
│   ├── vc-envelope/                       # W3C VCDM 2.0 COSE, OpenID4VP & KleinBottleStateMachine
│   ├── zk-stark/                          # Plonky3 0.8.0 KoalaBear Poseidon2 AIR & O(1) folding
│   ├── nullifier-registry/                # EpochWindow, CRDT gossip, ShardWal, tripwires & decoys
│   ├── trust-log/                         # RFC 9942/9943 log, 2k > n+f witnesses, HybridPq & KleinTrap
│   └── oblivious-relay/                   # BlindRelay encrypted transport + No-Blind-Signing checks
├── implementations/                       # Reference bindings moved cleanly under implementations/
│   ├── java/                              # Java 21 core & Spring Boot WebAuthn Business Wallet
│   └── node/                              # Node.js core, GF(256) Bound Shamir & scenarios
├── vectors/v1_golden.json                 # Cross-language golden vector
├── proofs/                                # Portable STARK, Groth16, COSE bundle & Lean axiom audit
├── simulations/                           # Multi-runtime simulation script (run_simulations.sh)
└── showcase/                              # Interactive Next.js GitHub Pages showcase
```

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
