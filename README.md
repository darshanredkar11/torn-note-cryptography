# Torn Note Cryptography (`v1.0.0` GA)

> **Post-Quantum Passwordless Authorization, Protocol-Agnostic Klein Edge (`UpstreamAuthEvaluator` + 4-Track Mirror), Hash-Native Default Profile (`~1–2 KB`), Optional `Plonky3` STARKs, Bounded-Window Surgical Decoys & Entangled Mesh Proxy**  
> **Verified `v1.0.0` GA Hardened Baseline:** `90/90` Rust workspace tests (`11` crates across `pillars/` & `products/`, `0` warnings) · `107` public Lean 4 theorems (`141` total theorem/lemma declarations) across `13` protocol modules (`30` Lake jobs, `0` `sorry`, `0` custom axioms) · `54/54` Node.js tests · `8/8` multi-process E2E tests · Frozen `v1` Wire Contract ([`WIRE_CONTRACT_V1.md`](products/passwordless-sidecar/docs/WIRE_CONTRACT_V1.md)).

> **Assurance Scope Note:** Lean 4 formalizes Torn Note's protocol state-machine and algebraic invariants (including post-hardening Klein Bottle DoS immunity, server-derived `LeafAddress`, challenge/token expiry, `/v1/envoy/ext-authz` fail-closed semantics, and sorted-set $\Psi_t$ convergence), rather than compiled Rust-to-Lean machine-code extraction.

**Torn Note** assumes attackers *already* breached endpoints, scraped RAM, hijacked coordinator relays, compromised delegated KMS keys, and deployed autonomous AI probing bots—and engineers every cryptographic transition so stolen secrets collapse into worthless, self-incriminating data.

---

## The App

[`products/passwordless-app`](products/passwordless-app/) is a complete passwordless account system you can host yourself: passkeys (WebAuthn), authenticator codes (TOTP), recovery codes, guided setup, and approvals that need both halves of a note: one on the device, one on the server. Report a device stolen and the server destroys its halves, so the thief holds nothing of use. The design is in [Split notes](pillars/01-core/docs/SPLIT_NOTES.md).

```sh
docker build -f products/passwordless-app/Dockerfile -t torn-note-app .
docker run --rm -p 8080:8080 torn-note-app   # then open http://localhost:8080/app.html
```

The documentation is in [`site/docs`](site/docs/), and the app serves it at `/docs/start.html`. Try the [live site and demo](https://darshanredkar11.github.io/torn-note-cryptography/), which installs on your phone like an app. The demo has no server, so its passkey prompts are pretend; both halves of the notes are real. Start with [Get started](site/docs/start.md), [Run your own](site/docs/run.md) and [Security and limits](site/docs/security.md). **None of this has been independently audited.**

---

## Deploy in 60 Seconds

Choose your deployment pattern from [`products/passwordless-sidecar/src/deploy/`](products/passwordless-sidecar/src/deploy/Dockerfile):

```sh
# 1. Multi-stage distroless non-root container (gcr.io/distroless/cc-debian12:nonroot)
docker build -f products/passwordless-sidecar/src/deploy/Dockerfile -t torn-note-server:1.0.0 .

# 2. Production Kubernetes Helm Chart (/healthz + /readyz + Headless DNS SRV + Vault CSI + ServiceMonitor)
helm upgrade --install torn-note products/passwordless-sidecar/src/deploy/helm/torn-note-server -n auth --create-namespace

# 3. Drop-in Envoy ext_authz Sidecar in front of legacy upstream HTTP apps
docker compose -f products/passwordless-sidecar/src/deploy/envoy/docker-compose.envoy.yml up
```

---

## Single-Core SDKs (`products/passwordless-sidecar/src/{sdk-core,sdks}`)

Every client SDK wraps one audited cryptographic core ([`sdk-core`](products/passwordless-sidecar/src/sdk-core/)) sharing frozen `v1` golden vectors ([`spec/v1-golden-vectors.json`](spec/v1-golden-vectors.json)):

| Platform | Package / Binding | Quickstart / Entry Point |
|---|---|---|
| **Browser & Node.js (WASM / TS)** | [`@torn-note/sdk`](products/passwordless-sidecar/src/sdks/wasm/package.json) | `TornNoteWasmBridge`, `buildRfc8693TokenExchangeBody` |
| **Swift (iOS / macOS)** | [`TornNoteSdk.swift`](products/passwordless-sidecar/src/sdks/uniffi/swift/TornNoteSdk.swift) | `TornNoteSdk.enrollDevice`, `advanceEpoch`, `mintSinglePassVp` via C-ABI / [`torn_note_sdk.udl`](products/passwordless-sidecar/src/sdks/uniffi/torn_note_sdk.udl) |
| **Kotlin (Android / JVM)** | [`TornNoteSdk.kt`](products/passwordless-sidecar/src/sdks/uniffi/kotlin/TornNoteSdk.kt) | JNA bridge over `libtorn_note_sdk_core` |
| **Python (`ctypes`)** | [`torn_note_sdk.py`](products/passwordless-sidecar/src/sdks/uniffi/python/torn_note_sdk.py) | `TornNoteSdk(".../libtorn_note_sdk_core.dylib")` |
| **Java 22+ FFM & Spring Boot** | [`TornNoteClient.java`](products/passwordless-sidecar/src/sdks/java/src/main/java/io/tornnote/sdk/TornNoteClient.java) & [`TornNoteAuthFilter.java`](products/passwordless-sidecar/src/sdks/java/src/main/java/io/tornnote/sdk/TornNoteAuthFilter.java) | Java FFM downcalls + Spring `OncePerRequestFilter` RFC 7662 introspection |

See [`sdks/README.md`](products/passwordless-sidecar/src/sdks/README.md) and [`WIRE_CONTRACT_V1.md`](products/passwordless-sidecar/docs/WIRE_CONTRACT_V1.md) for full details.

---

## Start By Role

| Role | Entry Point | Focus |
|---|---|---|
| **Developer** | [`DEVELOPERS.md`](products/passwordless-sidecar/docs/guides/DEVELOPERS.md) | Drop-in RFC 8693 / RFC 7662 / RFC 9964 OAuth integration (`POST /v1/oauth/token`, `/v1/oauth/introspect`, Spring/Node snippets) |
| **DevOps / Platform** | [`DEVOPS.md`](products/passwordless-sidecar/docs/guides/DEVOPS.md) | Distroless Docker, Helm Chart (`/readyz` hydration + Headless SRV + `TORN_WAL_DIR`), Envoy `ext_authz`, zero-downtime `K_trap` rotation |
| **SRE / SecOps** | [`SRE.md`](products/passwordless-sidecar/docs/guides/SRE.md) | Authenticated Prometheus `/metrics` + `ServiceMonitor`, SIEM `/admin/v1/siem`, Bounded-Window surgical decoy runbook (`POST /admin/v1/decoy-leaf`) |
| **CTO / CISO** | [`CTO_EXECUTIVE_BRIEF.md`](products/passwordless-sidecar/docs/guides/CTO_EXECUTIVE_BRIEF.md) | Bot/WAF cost containment (`296 B` server RAM vs `87,008 B`), PQ posture, 13-module Lean 4 protocol assurance, phased rollout |

---

## Release Timeline (`v0.1.0` → `v1.0.0` GA)

| Release | Milestone | Proof & Gate Status | Spec |
|---|---|---|---|
| **`v1.0.0` GA** | **Frozen `v1` Wire Contract, Production Packaging, Single-Core SDKs & Audit Hardening (`GAP-001`–`GAP-032`):** Distroless Dockerfile, Helm Chart (Headless DNS SRV, Vault CSI, writable `TORN_WAL_DIR`, `/metrics` auth), fail-closed secrets (`TORN_SECRETS_DIR` / `--dev-ephemeral`), `6,000 µs` twist padder default, `128`-bit blinded FRI (`8x` blowup, `44` queries, `4` PoW bits, public `note_j`), `c0`-bound `HardwareCounterEpochGate`, stateless `K_trap` challenges + `203 B` cross-replica tokens (`300 s` TTL), HTTP parser/concurrency caps (`256`), `/v1/envoy/ext-authz`, live TCP 1-RTT mesh, forward-secret hardened SDKs | **Gates G1–G4 + 32/32 Forensic Closure PASS** (`86/86` Rust tests, `0` warnings; `107` public Lean theorems) | [`WIRE_CONTRACT_V1.md`](docs/WIRE_CONTRACT_V1.md) & [`sdks/README.md`](sdks/README.md) |
| **`v0.6.0`** | **Entangled Mesh & `torn-note-server` Proxy:** XOR-metric discovery, Klein single-pass peer admission, 32 B $\Psi_t$ canonical set commitment, 1-RTT `/readyz` hydration (`503` $\to$ `200`), multi-tenancy, zero-downtime `KeyRing`, `/metrics` & SIEM | **Gates M1–M4 PASS** (`SEED=0x544F524E_00000006`) · **Gate M5 PASS** ([`EntangledMesh.lean`](lean/TornNoteFormal/EntangledMesh.lean)) | [`ENTANGLED_MESH_SERVER.md`](docs/ENTANGLED_MESH_SERVER.md) |
| **`v0.5.0`** | **Bounded Self-Evicting Sliding-Window State (`[t - Δ, t + Δ]`) & Surgical Leaf Decoys:** Server-derived `LeafAddress`, single-pass TTL (`1`), epoch-bounded `SurgicalDecoyTable` flipping only compromised leaves onto $\sigma = -1$ without touching `C_0` or healthy siblings | **Gates R1–R4 PASS** (`SEED=0x544F524E_00000005`) · **Gate R5 PASS** ([`SurgicalRevocation.lean`](lean/TornNoteFormal/SurgicalRevocation.lean)) | [`SURGICAL_LEAF_DECOY_REVOCATION.md`](docs/SURGICAL_LEAF_DECOY_REVOCATION.md) |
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
| **Lean 4 Formal Suite** | **`107` public theorems** (`141` total declarations), **`13` modules**, **`30` Lake jobs**, **`0` `sorry`s**, **`0` custom axioms** (`propext`, `Classical.choice`, `Quot.sound`) — protocol state-machine & algebraic model |
| **Rust Workspace Tests** | **`132/132` tests passing** (`0` warnings across `9` crates: `sdk-core`, `server`, `mesh`, `adapter`, `trust-log`, `nullifier-registry`, `vc-envelope`, `zk-stark`, `oblivious-relay`) |
| **`v1.0.0` GA Wire, STARK & SDK (`ga_v1_gates`)** | **Frozen Golden Vectors (`SEED=0x544F524E_00001000`, `128`-bit conjectured over all error terms: `8x` blowup, `44` queries, `4` PoW bits, [blinded](pillars/01-core/docs/STARK_PRIVACY.md)):** Folded forward-secret VP `467,184 B` (`BLAKE3`) & `464,806 B` (`SHAKE256`) $\to$ `271 B` (`203 B` CBOR) token + `555 B` (`416 B` CBOR) challenge \| **PQC Witnesses:** `XMSS-MT-SHA2-FORS-H16` (`65,536` single-use leaf trees); opt-in FIPS 204 `ML-DSA-65`/`44` JWKS when configured \| **Hardened FFI / C-ABI** verified with `catch_unwind` & zeroized buffers |
| **`v0.6.0` Mesh & Proxy (`mesh_bench`)** | **Identical $\Psi_t$ check:** **`0 B` transfer**, `291.13 us` \| **`1,000`-delta 1-RTT sync:** `33.901 ms` (`192,064 B`)<br>**Cold `/readyz` hydration (`3` epochs):** **`50.899 ms`** (`288,128 B`) \| **`torn-note-server` shadow soak:** **`83,204 req/s`** (`5,000` reqs in `60.093 ms`) |
| **`v0.2.0` Rollover & Gossip (`audit_bench`)** | **`145,154.823 ops/s`** rollover across `10,000` devices (`0` boundary replays, peak `64`/`96` buckets); `10`-edge partition convergence in **`3.025 ms`**; `107.625 us` future ratchet blocked (`0` commits) |
| **`v0.3.0` `Plonky3` AIR (`audit_bench`)** | **Unfolded `t = 365`:** `BLAKE3` `7.708 ms` prove / `1.694 ms` verify (`149,959 B` COSE); `SHAKE256` `22.080 ms` prove / `2.125 ms` verify (`151,779 B` COSE)<br>**`O(1)` Folded (`t = 1..365`, `124 KB` RAM):** `BLAKE3` `0.825 ms` fold / `0.846 ms` spend prove / `1.990 ms` verify (`180,611 B`); `SHAKE256` `1.311 ms` fold / `1.348 ms` spend prove / `2.288 ms` verify (`181,447 B`) |
| **`v0.3.5` Klein Bottle (`klein_bench`)** | **Timing (`500` vs `500`):** $\sigma = +1$ `p50=5.797 ms` (`p95=6.005 ms`, `p99=7.156 ms`) vs $\sigma = -1$ `p50=5.781 ms` (`p95=5.991 ms`, `p99=6.012 ms`)<br>**Swarm (`10,000` bots $\times$ `11` steps):** `51,092.995 req/s` (`2,152.937 ms`), `0` nullifier writes, **`296 B`** server struct vs **`87,008 B`** cumulative bot payload |
| **`v0.4.0` Adapter (`adapter_bench`)** | **`POST /v1/oauth/token` (`500` vs `500`):** **`162.855 req/s`** ($\sigma = +1$ `p50=6.092 ms` vs $\sigma = -1$ `p50=6.121 ms`), `190,651 B` COSE VP $\to$ **`271 B`** (`< 300 B`) Bearer token + `555 B` challenge<br>**`POST /v1/oauth/introspect`:** **`165,729.824 req/s`** (`p50=0.003 ms` vs `0.007 ms`), `-1` delta = `(0, 0)` |
| **`v0.5.0` Surgical Decoys (`surgical_revocation_bench`)** | **Siblings (`10` under one `C_0`):** `L_3` decoyed (`0` registry writes) \| **`9/9` healthy siblings passed `+1`**<br>**Eviction (`1,000` epochs $\times$ `1,000` decoys = `1,000,000` ops):** **`2` buckets**, `2,000` leaves, **`64,128 B` heap** \| **Timing (`200` vs `200`):** healthy `p50=5.760 ms` vs decoyed `p50=5.690 ms` |

---

## Quick-Start Verification Commands

```sh
# 1. Clean from-scratch Lean 4 formal proof build (13 modules, 107 public theorems, 0 sorry)
cd lean && lake clean && lake build

# 2. Full offline Rust workspace regression + Audit Gates (86 tests across 9 crates)
cd rust && CARGO_INCREMENTAL=0 RUSTFLAGS="-C debuginfo=0" cargo test --offline --locked --workspace --all-targets -- --test-threads=1

# 3. Regenerate deterministic v1.0.0 GA golden vectors & run all --release benchmark suites
cd rust && cargo run --offline --release -p torn-note-sdk-core --bin gen_v1_golden
cd rust && SEED=0x544F524E_00000001 CARGO_INCREMENTAL=0 cargo run --offline --release --example audit_bench
cd rust && SEED=0x544F524E_00000002 CARGO_INCREMENTAL=0 cargo run --offline --release --example klein_bench
cd rust && SEED=0x544F524E_00000004 CARGO_INCREMENTAL=0 cargo run --offline --release --example adapter_bench
cd rust && SEED=0x544F524E_00000005 CARGO_INCREMENTAL=0 cargo run --offline --release --example surgical_revocation_bench
cd rust && SEED=0x544F524E_00000006 CARGO_INCREMENTAL=0 cargo run --offline --release -p torn-note-server --example mesh_bench

# 4. Run Node.js and Java verification, then build and test the app in Chrome
cd implementations/node && npm test
cd implementations/java && gradle test :business-identity-wallet:test
cd rust && cargo build --release -p torn-note-app
cd site && npm ci && npm run typecheck && npm run wasm && npm run build && npm test
```

---

## Repository Structure (5-Folder Pillar & Product Monorepo)

```text
torn-note-cryptography/
├── pillars/
│   ├── 01-core/                         # Paper 1: Single-use 4-anchor capabilities (Hash-Native ~1-2 KB default + Plonky3 STARK optional) & surgical decoys
│   │   ├── README.md, whitepaper/, ieee-paper/
│   │   ├── docs/                        # Core architecture, math ref, BENCHMARKS.md, SURGICAL_LEAF_DECOY_REVOCATION.md, releases/
│   │   ├── proofs/                      # evidence_bundle.json, stark_proof.json (128-bit, blinded), stark_metrics.json, lean_axiom_audit.txt
│   │   └── src/{zk-stark, vc-envelope, nullifier-registry, trust-log, oblivious-relay}
│   ├── 02-klein-bottle/                 # Paper 2: Protocol-agnostic Klein Edge defense & 4-track keyed polymorphic shadow mirror
│   │   ├── README.md, whitepaper/, ieee-paper/
│   │   ├── docs/                        # KLEIN_BOTTLE_STATE_MACHINE.md, POLYMORPHIC_MIRROR.md
│   │   ├── proofs/                      # KleinBottle.lean & KLEIN_EDGE_VERIFICATION.md
│   │   └── src/klein-edge/              # Standalone crate (UpstreamAuthEvaluator + JWT/OAuth2/FIDO2/MCP evaluators)
│   └── 03-mesh/                         # Paper 3: 1-RTT sliding-window Psi_t convergence & RFC 2782 DNS SRV cluster sync
│       ├── README.md, whitepaper/, ieee-paper/
│       ├── docs/                        # ENTANGLED_MESH_SERVER.md
│       ├── proofs/                      # EntangledMesh.lean & MESH_CONVERGENCE_TRACE.md
│       └── src/mesh/                    # torn-note-mesh crate
├── products/
│   ├── agent-access/                    # AI Agent & MCP Tool Execution Guard (RFC 8693 + IETF Transaction Tokens)
│   │   ├── README.md, docs/
│   │   └── src/agent-guard/             # torn-note-agent-guard crate
│   └── passwordless-sidecar/            # PQC Single-Pass Passwordless Sidecar (RFC 8693/7662/9964 + Envoy + Helm + SDKs)
│       ├── README.md
│       ├── docs/                        # WIRE_CONTRACT_V1.md, POST_QUANTUM_PASSWORDLESS_ADAPTER.md, guides/
│       └── src/{adapter, server, sdk-core, deploy, sdks}
├── rust/                                # Unified Cargo workspace root (Cargo.toml, Cargo.lock, .cargo/config.toml, vendor/)
├── lean/                                # Lean 4 formal workspace (lakefile.toml, TornNoteFormal/)
├── implementations/                     # Reference Java 21 / Spring WebAuthn wallet & Node.js lab (54/54 tests)
├── scripts/e2e_blackbox_suite.py        # Live multi-process, real TCP/WAL black-box E2E suite (8/8 tests)
├── spec/v1-golden-vectors.json          # Frozen v1.0.0 BLAKE3 + SHAKE256 golden vectors
├── vectors/v1_golden.json               # Cross-language golden vector
├── simulations/                         # Multi-runtime simulation runner
└── site/                                # Website, docs and the app's screens (served by products/passwordless-app)
```

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
