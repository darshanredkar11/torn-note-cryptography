# Changelog

All notable changes to `torn-note-cryptography` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Split notes** (`pillars/01-core/src/split-note`): Half A on the device and Half B on the server, each a single-use FORS key. The server destroys its half on use, and all of them when a device is reported stolen. Proved in `SplitNote.lean`, and checked against the original Merkle rules in Node.
- **Report stolen** in the app, also with a recovery code. The stolen device keeps getting ordinary answers (Klein Edge); the owner sees its attempts blocked.
- **Passwordless app** (`products/passwordless-app`, `site/`): sign-up and sign-in with passkeys, guided setup, authenticator codes, recovery codes, trusted devices, sample approvals, activity history. Ships as one container, with a Render blueprint. Tested in Chrome by `site/test/app.test.mjs`.
- **Scroll story** on the home page: the life of a torn note in eight chapters, drawn from the scroll position. No libraries, and still pictures for people who prefer less motion.
- **New website and docs** in `site/`, replacing `showcase/`. It installs as an app (PWA), opens offline, and runs as a demo where there is no server.
- `launch_server` lets other programs embed `torn-note-server`. `TORN_ENROLLMENT_TTL_HOURS` replaces the fixed 24-hour enrollment.

### Fixed
- The browser SDK works: it now exports the memory functions its wrapper needs, and releases buffers correctly. It builds for `wasm32-unknown-unknown`.
- **Bounded storage:** the nullifier log on disk now shrinks when the window moves, as the papers describe. Hash-Native spends are kept exactly until their batch ends. This changes their registry keys, so start with an empty `TORN_WAL_DIR` if you use them.

### Security
- **STARK proofs did not hide the secrets behind them.** They used Plonky3's non-hiding mode. Traces are now masked and commitments salted with fresh randomness per proof, unblinded proofs are refused, and the browser SDK passes in the browser's randomness (`torn_note_sdk_add_entropy`). **Breaking:** update servers and clients together, and enroll devices again, because proofs already sent cannot be blinded.
- **STARK soundness was overstated.** The `130`-bit figure counted FRI queries only. Over all error terms it was about 107. It is now 128 conjectured and 69 proven, checked by tests against Plonky3's calculator.
- **Folded logins did not depend on the enrolled secret.** The epoch gate signed `C_0`, the epoch and a counter, but not the checkpoint, so `torn-note-server` accepted a folded proof built on an invented secret or a later expiry from anyone with the device's signing keys and a gate token. The gate now signs the secret's commitment, `t_max` and `max_k`. **Breaking:** gate tokens are 136 bytes, and hardware must sign after the epoch step.
- **A captured login could lock its device out.** Sending an old login again, then probing with the answer, put the device on the revocation list. Only a login signed for the current challenge, audience and channel now counts as evidence against a device.
- **Signing out everywhere** in the app needs a live session and a recent passkey check. A phished authenticator code or an old cookie could end trust in every device.
- A malformed `Authorization` header could panic the handler of `/v1/envoy/ext-authz`.
- **Proof length is checked.** The prover states its own trace length, and a longer one lowers soundness. Only the expected length is accepted.
- **Libraries upgraded:** `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650, -0659) and SQLite 3.54.1 (RUSTSEC-2026-0459).
- **Correction:** the STARK does not hide which note was used. `C_0`, `epoch_t` and `note_j` are public. See `pillars/01-core/docs/STARK_PRIVACY.md`.
- **Single-use notes were reusable.** The registry recorded the proof nullifier, which absorbs the challenge nonce, so one note could be spent again under every fresh challenge, past the `max_k` limit. The registry now records a note spend key: `(C_0, epoch_t, note_j)` for STARK notes and `(C_0, note_j)` for Hash-Native notes, whose leaves do not prove an epoch. Applies to OAuth token exchange, Hash-Native capabilities and the MCP agent guard.
- **Simultaneous spends.** A clustered login now stands only if a majority of nodes confirm the note was unspent (`POST /mesh/v1/note-claim`). Without a majority, logins are refused.
- **Hash-Native notes** stay spent after their epoch bucket is evicted.
- **Post-quantum login.** `torn-note-server` requires an ML-DSA-65 proof (`pq_proof`) on every token exchange, on top of the Ed25519 chain. Enrollment takes `holder_pq_pk_hex` and `hw_gate_pk_hex` and returns `pq_enrollment_cert_hex`. The `ml-dsa` crate has not been independently audited.
- **Several devices per server.** Epoch tokens are checked against each device's certified key. Previously all devices had to share the one in `TORN_HW_GATE_PK_HEX`.
- **Timing.** Login and anonymous introspection responses are released at fixed intervals, calibrated at startup, outside the tenant lock.
- **Fake-token oracle.** Anonymous introspection answered real tokens with a bare `active: false`, unlike fake ones. Both now get the same kinds of answer.
- `TORN_CLUSTER_SIZE` is required with `TORN_MESH_HEADLESS_SRV`. Running nodes refresh peers and catch up every 10 s.
- Mesh reconciliation now converges when two partitioned nodes accepted the same note, instead of failing hydration.
- **Upgrade note:** spends recorded by earlier versions use the old key. Nodes and SDKs from earlier versions cannot take part in logins with this one. Deploy all mesh nodes together, use an odd number of nodes (three or more), and re-enroll devices with new seeds so notes spent before the upgrade cannot be spent once more.

- **Servers believed any answer from a peer's address.** Only requests were authenticated, so whoever could answer on the network could make a server ready, vote for a login, or revoke a device. Requests and answers are now both authenticated and tied together.
- **Every server had the same identity.** Each now has its own key, as the Mesh paper describes, and votes are counted per key. List the keys in `TORN_MESH_NODE_KEYS` to refuse everyone else.
- **Revocations stayed on the server that made them**, and were lost at a restart, as were decoys. They are now sent to every server and kept in `TORN_WAL_DIR`.
- **A server could not rejoin after a network split** if it had recorded a spend alone. State is now exchanged in both directions.
- **A login changed in transit could get its device revoked**, by altering a field the device had not signed. The post-quantum login proof now covers every field of the request.
- **Anonymous requests could grow the transparency log without limit.** Each step of a fake session is recorded once, and at most 1,000 per run.
- **Agent guard: one captured call could become any other call**, to another tool, with other arguments, as another agent, at another gateway. A call now needs a signature by the agent's own registered ML-DSA-65 key over everything in it, and must be addressed to that gateway. The guard no longer accepts made-up nonces or the caller's clock, a decoyed note is dead in every epoch, and it refuses to start without its secrets and storage.
- **Business wallet: one note could be spent once per tenant, and again through the older profile.** It is now spent on `(inventory_id, note_id)` alone, as the wallet paper requires.
- **App:** one account or IPv6 network can no longer fill the queue of open passkey prompts, and signing out reports a database error instead of success.
- **Helm chart:** servers ran on temporary disks, or on one shared disk. It is now a StatefulSet with a disk for each server, on by default. Delete the old Deployment before upgrading.
- **App: a stolen passkey no longer opens an account from a new device.** The new device must be let in by a trusted one, which signs the request and the number on the new screen with a note, or by a recovery code. Signing out keeps a device trusted; **Forget this device** ends that. One of a book's last notes now signs for the next book.
- **Deploying:** `DEPLOY.md` installs the app on one small AWS server with one line. GitHub builds, tests and publishes the image.
- `torn-note-server` refuses to start in production without `TORN_WAL_DIR`.
- **Breaking:** update all servers and clients together. Mesh messages and login proofs have a new format. In the agent guard, `register-root` is replaced by `register-agent`, and calls need `agent_signature_b64url`. Wallet spend records written by the bound profile start with a tenant name: remove that prefix before upgrading, or notes already spent could be spent once more.

### Planned
- Hardware HSM/KMS signer integration for NIST `ML-DSA-65` and multi-organization WAN witness quorum benchmarks.

## [1.0.0 Hardening (Waves 1–3: GAP-001..GAP-032)] - 2026-12-15

### Security & Hardening
- **Wave 1 (`GAP-001`–`GAP-006`, Critical Cryptographic & Fail-Closed Fixes):**
  - Replaced non-binding `note_j` lookup with in-AIR constrained `note_j` binding in `TornNoteRatchetAir` & `SpendStepAir` (`GAP-001`), preventing intra-epoch replay swaps.
  - Derived `LeafAddress` server-side from STARK-proven `(aud, scope, epoch_t, note_j)` (`GAP-002`) instead of trusting client-supplied headers.
  - Bound `HardwareCounterEpochGate` tokens cryptographically to root `C_0` (`GAP-003`).
  - Removed deterministic startup key derivation in production `torn-note-server`, enforcing fail-closed `TORN_SECRETS_DIR` file loading or explicit `--dev-ephemeral` CSPRNG seeding (`GAP-004`).
  - Enforced real `XMSS-MT-SHA2-FORS-H16` signatures for `TrustLog` witnesses and restricted `/.well-known/jwks-pqc.json` `ML-DSA-65`/`44` emission strictly to configured FIPS 204 keys (`GAP-005`).
  - Added fail-closed Envoy `ext_authz` route `/v1/envoy/ext-authz` returning `200 OK` exclusively when `active == true` and `401` on all shadow/expired/malformed tokens (`GAP-006`).
- **Wave 2 (`GAP-007`–`GAP-017`, Operational Resilience, Mesh Networking & SDKs):**
  - Prevented 4-probe unauthenticated `D_neck` victim `C_0` revocation DoS in `KleinBottleStateMachine` by requiring verified issuer provenance before writing to `RevocationDeltaFilter` (`GAP-007`).
  - Enforced real `SystemTime` wall-clock timestamps and `300 s` challenge expiry (`GAP-008`), `300 s` token TTL, and cross-replica stateless Encrypt-then-MAC `203 B` (`271 B` b64url) `OpaqueSessionToken` introspection (`GAP-009`).
  - Persisted `note_epoch` in `ShardWal` for lossless post-restart `epoch_buckets` / $\Psi_t$ recovery and wired `TORN_WAL_DIR` into `torn-note-server` (`GAP-010`).
  - Purged permanent `s0_raw` from `sdk-core::DeviceState`, switching `mint_single_pass_vp` to forward-secret `Plonky3FoldedSpend` (`GAP-011`) with panic-safe `catch_unwind` and zeroized `extern "C"` buffers (`GAP-017`).
  - Hardened HTTP/1.1 parser against Slowloris (`5 s` timeouts), header OOM (`4096 B` line, `64` headers, `16384 B` total -> `431`), and smuggling (`400` on duplicate `Content-Length` / `Transfer-Encoding`) (`GAP-012`), plus bounded per-tenant concurrency (`TORN_MAX_CONCURRENT_REQUESTS=256`, lock-free `/healthz`/`/readyz`, panic isolation) (`GAP-013`) and default-enabled `6,000 µs` `ConstantTimeTwistPadder` (`GAP-014`).
  - Implemented authenticated `/mesh/v1/*` TCP/HTTP 1-RTT hydration gating `/readyz`, live decoy/nullifier broadcast, RFC 2782 DNS SRV discovery (`GAP-015`), and live `RevocationDeltaFilter`/`TrustLog` merging in `exchange_token` (`GAP-016`).
- **Wave 3 (`GAP-018`–`GAP-032`, Cryptographic Hygiene, SDKs, Helm, Lean 4 Parity & Packaging):**
  - Replaced evictable pre-auth challenge FIFO with stateless `K_trap`-authenticated challenge nonces + bounded `real_sessions` cap (`GAP-018`, `GAP-032`).
  - Upgraded FRI parameters (`log_blowup = 3`, `num_queries = 42`, `pow_bits = 4` = `130`-bit conjectured soundness) with `512 KiB` proof CBOR cap and `catch_unwind` verification (`GAP-019`).
  - Replaced XOR $\Psi_t$ accumulation with collision-resistant canonical sorted-set BLAKE3 Merkle commitments (`GAP-020`), added `MAX_FUTURE_SKEW_MS` + duplicate key checks on `TrustLog` witnesses (`GAP-021`), constant-time MAC + expiry in `oblivious-relay` (`GAP-022`), authenticated `/metrics` + escaped Prometheus labels + uniform `/readyz` gating (`GAP-023`), and `400` rejection on malformed `channel_binding` (`GAP-024`).
  - Hardened Java FFM, Spring Boot filter, Swift, Kotlin, Python, and WASM/TS SDKs (`GAP-025`, `GAP-026`), aligned Helm/Docker/Compose manifests (`GAP-027`), closed all Lean 4 protocol-model parity theorems (`GAP-028`, `107` public theorems across `13` modules, `0` `sorry`), unified all workspace/package versions to `1.0.0` (`GAP-030`), regenerated `v1.0.0` `proofs/` and `spec/v1-golden-vectors.json` (`GAP-031`, folded VP `432,441 B` BLAKE3 / `432,527 B` SHAKE256), and synced documentation & showcase (`GAP-029`).

## [1.0.0] - 2026-12-10

### Added
- **Frozen `v1` Wire Contract & Deterministic Golden Vectors ([`docs/WIRE_CONTRACT_V1.md`](docs/WIRE_CONTRACT_V1.md), [`spec/v1-golden-vectors.json`](spec/v1-golden-vectors.json)):**
  - Froze CBOR/COSE tags (`COSE_Sign1` Tag `18`, `vds = 395`, `vdp = 396`), `SpendProofV2::Plonky3Ratchet` / `Plonky3FoldedSpend`, fixed-length Klein Bottle frames (`203 B` `OpaqueSessionToken`, `416 B` `NextChallengeEnvelope`), and HTTP/OAuth endpoints (`/v1/auth/challenge`, `/v1/oauth/token`, `/v1/oauth/introspect`, `/.well-known/jwks.json`, `/.well-known/jwks-pqc.json`, `/healthz`, `/readyz`, `/metrics`, `/admin/v1/decoy-leaf`, `/admin/v1/siem`).
  - Programmatically generated deterministic `v1.0.0` golden vectors (`SEED=0x544F524E_00001000`) covering both `BLAKE3` (`192,470 B` VP) and `SHAKE256` (`191,784 B` VP) profiles (`271 B` Bearer token, `555 B` challenge).
- **Track A — Production Packaging & Distribution (`deploy/`):**
  - [`deploy/Dockerfile`](deploy/Dockerfile): Multi-stage stripped `--release` `torn-note-server` build onto `gcr.io/distroless/cc-debian12:nonroot` (`USER nonroot:nonroot`).
  - [`deploy/helm/torn-note-server/`](deploy/helm/torn-note-server/Chart.yaml): Production Helm chart (`version: 1.0.0`, `appVersion: "1.0.0"`) with `/healthz` liveness + `/readyz` hydration probes, Kubernetes Headless DNS SRV service (`clusterIP: None`, `publishNotReadyAddresses: true`), Vault/KMS CSI secret mounts (zero plaintext `.env`), `runAsNonRoot` + `readOnlyRootFilesystem`, and Prometheus `ServiceMonitor`.
  - [`deploy/envoy/`](deploy/envoy/envoy-ext-authz.yaml): Envoy `ext_authz` filter sidecar & `docker-compose.envoy.yml` wiring upstream apps directly through `torn-note-server`.
- **Track B — Single-Core Multi-Language SDKs (`rust/sdk-core/` & `sdks/`):**
  - [`rust/sdk-core/`](rust/sdk-core/): Canonical audited client facade (`torn-note-sdk-core`) compiled as `rlib`, `cdylib`, and `staticlib` with `#[no_mangle] pub extern "C"` FFI (`enroll_device`, volatile-wiped `advance_epoch`, `mint_single_pass_vp`, `build_rfc8693_token_exchange_body`).
  - [`sdks/wasm/`](sdks/wasm/), [`sdks/uniffi/`](sdks/uniffi/torn_note_sdk.udl), [`sdks/java/`](sdks/java/), and [`sdks/README.md`](sdks/README.md): TypeScript/WASM, UniFFI UDL + `torn_note_sdk.h`, Swift, Kotlin, Python (`ctypes` verified end-to-end against `libtorn_note_sdk_core`), and Java 22+ FFM + Spring Boot `OncePerRequestFilter`.
- **GA Verification Gates G1–G4 ([`ga_v1_gates.rs`](rust/sdk-core/tests/ga_v1_gates.rs)):** Verified `59/59` Rust workspace tests across `9` crates (`0` warnings), `30/30` Lean 4 Lake jobs (`102` theorems, `0` `sorry`), and `54/54` Node.js tests.

## [0.6.0] - 2026-12-10

### Added
- **Entangled State-Vector Mesh ([`rust/mesh/`](rust/mesh/), `torn-note-mesh`):**
  - Deterministic XOR-metric peer discovery (`NodeId = BLAKE3("TORN-NODE/v6\0" || pk)`, `XorRoutingTable`) with zero central coordinator.
  - Klein-gated single-pass Node Admission (`admit_peer_single_pass`): rogue joins twist silently to `Orientation::ShadowMinusOne`, disclosing `0` real peers with `0` routing/registry mutations.
  - Order-independent 32-byte per-epoch state vector `Psi_t = BLAKE3("TORN-PSI/v6\0" || epoch_t || nullifier_xor || decoy_xor || crl_root)`, 0-byte identical-state fast path (`291.13 us`), 1-RTT symmetric-difference reconciliation (`1,000` diffs converged in `33.901 ms` / `192,064 B`), and strict `/readyz` (`503` $\to$ `200 OK`) hydration gating (`50.899 ms` across `3` active epochs).
- **Deployable Multi-Tenant Proxy ([`rust/server/`](rust/server/), `torn-note-server`):**
  - Multi-tenant `TenantContext` isolation (`X-Tenant-Id`), zero-downtime overlapping `KeyRing` rotation (`K_trap` fallback introspection + overlapping active/previous JWKS `kid`s), multi-threaded `TcpListener` binary, `/healthz`, `/readyz`, Prometheus `/metrics`, authenticated SRE surgical decoy API (`POST /admin/v1/decoy-leaf`) with 1-RTT mesh push, and structured JSON `TrustLog` SIEM exporter (`/admin/v1/siem`).
  - Verified `torn-note-server` shadow absorption throughput at **`83,204 req/s`** (`5,000` requests in `60.093 ms`, `SEED=0x544F524E_00000006`).
- **Lean 4 Gate M5 ([`EntangledMesh.lean`](lean/TornNoteFormal/EntangledMesh.lean)):** Proved `psi_order_independent_convergence`, `hydration_guarantees_no_stale_spend`, `tenant_isolation_noninterference`, and `rogue_join_never_mutates_mesh_state` across `30` Lake jobs (`13` modules, `102` theorems, `0` `sorry`, `0` custom axioms).
- **Documentation & Role Guides:** Added [`docs/ENTANGLED_MESH_SERVER.md`](docs/ENTANGLED_MESH_SERVER.md) and role-specific onboarding under [`docs/guides/`](docs/guides/DEVELOPERS.md) (`DEVELOPERS.md`, `DEVOPS.md`, `SRE.md`, `CTO_EXECUTIVE_BRIEF.md`).

### Changed
- **Repository Restructure:** Moved non-Rust reference implementations (`java/`, `node/`) under [`implementations/`](implementations/README.md) with preserved Git history and updated CI/simulation/test paths (`56/56` Rust workspace tests across `8` crates; `54/54` Node.js tests).

## [0.5.0] - 2026-12-10

### Added
- **Zero-CRL Surgical Leaf Decoys & Address-Blind Pre-Expired Leaves ([`rust/nullifier-registry/src/surgical_decoy.rs`](rust/nullifier-registry/src/surgical_decoy.rs)):**
  - Added `LeafAddress([u8; 32])` scoped strictly via `BLAKE3("TORN-LEAF-ADDR/v5\0" || aud || route_scope || epoch_t || leaf_idx)` inside `AddressBlindLeafContext` (`single_pass_ttl = 1`, zero sibling or tree-wide metadata).
  - Added epoch-bounded `SurgicalDecoyTable` (`decoy_leaf`, `is_decoyed`, `advance_epoch`) evicting expired epoch buckets in $O(\text{active window})$ without collateral revocation of `C_0` or sibling leaves.
- **Klein Bottle & Adapter Pre-Mutation Guard:** Wired `SurgicalDecoyCheck` directly into `KleinBottleStateMachine::transition` and `POST /v1/oauth/token` so decoyed, mis-scoped, out-of-window, or replayed leaves flip silently to $\sigma = -1$ with `0` `NullifierRegistry` writes (`0` warnings, `52/52` workspace tests passing).
- **Lean 4 Gate R5 ([`SurgicalRevocation.lean`](lean/TornNoteFormal/SurgicalRevocation.lean)):** Proved `surgical_decoy_preserves_siblings` (axiom-free), `decoyed_leaf_flips_to_shadow_without_registry_write` (`[propext]`), `single_pass_leaf_pre_expired_after_spend` (`[propext, Classical.choice, Quot.sound]`), and `address_blind_scope_isolation` (`[propext, Classical.choice, Quot.sound]`) across `28` Lake jobs (`12` modules, `97` theorems, `0` `sorry`).
- **Adversarial & Benchmark Suites (`SEED=0x544F524E_00000005`):** Added [`adversarial_surgical_revocation.rs`](rust/vc-envelope/tests/adversarial_surgical_revocation.rs) (Gates R1–R4), [`surgical_revocation_bench.rs`](rust/vc-envelope/examples/surgical_revocation_bench.rs) (`1,000,000` decoys processed $\to 2$ buckets / `2,000` leaves / `64,128 B`; healthy `p50=5.76 ms` vs decoyed `5.69 ms`), [`docs/SURGICAL_LEAF_DECOY_REVOCATION.md`](docs/SURGICAL_LEAF_DECOY_REVOCATION.md), and `TornNoteStoryPlayer.tsx` homepage explainer.

### Changed
- Documented the 2-Tier OAuth replacement pattern across [`docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md`](docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md) and [`README.md`](README.md).

## [0.4.0] - 2026-12-10

### Added
- **`torn-note-adapter` crate ([`rust/adapter/`](rust/adapter/)):** Drop-in Post-Quantum Passwordless OIDC / OAuth 2.0 sidecar wrapping `KleinBottleStateMachine` and `verify_and_spend_vp_channel_bound`.
  - `POST /v1/auth/challenge`: Issues channel-bound single-use nonces (`tn4_<b64u>`) tracked in a bounded FIFO (`MAX_PENDING_CHALLENGES = 16_384`), returning `(epoch_t, delta, base_action_digest_hex, ["BLAKE3", "SHAKE256"], d_neck)`.
  - `POST /v1/oauth/token` (RFC 8693 + Klein Edge): Strict POST-body ingress (`application/cose` or `application/x-www-form-urlencoded`, capped at `MAX_ADAPTER_BODY_BYTES = 524_288`) projecting `190,651 B` `AuthorizationVp` COSE presentations into compact `271 B` (`< 300 B`) opaque Bearer tokens and `555 B` challenge envelopes across both manifolds (`HTTP 200 OK`, `162.855 req/s`, `+1` `p50=6.092 ms` vs `-1` `p50=6.121 ms`).
  - `POST /v1/oauth/introspect` (RFC 7662): Authenticated Resource Servers receive `"active": true` exclusively for $\sigma = +1$ and `"active": false` for $\sigma = -1$; unauthenticated probes trigger stateless labyrinth escalation up to `D_neck = 4` (`165,729.824 req/s`, `(0, 0)` `-1` registry/session delta).
  - `GET /.well-known/jwks.json` & `GET /.well-known/jwks-pqc.json` (RFC 9964): Isolates legacy `OKP` (`Ed25519` / `EdDSA`) discovery from opt-in PQC `AKP` (`ML-DSA-65`, `ML-DSA-44`) keys.
- **Lean 4 Gate A5 ([`PasswordlessAdapter.lean`](lean/TornNoteFormal/PasswordlessAdapter.lean)):** Proved `no_401_403_oracle_on_token_exchange`, `shadow_token_never_active_on_honest_introspect`, `header_and_query_ingress_never_mutates_registry`, and `jwks_pqc_isolation_preserves_legacy_parser` (`26` Lake jobs, `0 sorry`, standard Lean axioms `[propext, Classical.choice, Quot.sound]`).
- **Adversarial Adapter Suite (`SEED=0x544F524E_00000004`):** Added [`adversarial_adapter_gates.rs`](rust/adapter/tests/adversarial_adapter_gates.rs) (Gates A1–A3) and [`adapter_bench.rs`](rust/adapter/examples/adapter_bench.rs) (Gate A4), bringing Rust workspace coverage to `47/47` tests across `6` crates.
- Documentation [`docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md`](docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md) and [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

### Security
- Enforced single-use bounded challenge redemption inside `TornNoteAdapter::exchange_token` so replaying an already-redeemed `(AuthorizationVp, nonce)` twists to $\sigma = -1$ without triggering `NullifierRegistry` payment idempotency.
- Blocked query-string (`400`), `GET` (`405`), `Cookie` / `Authorization` / `X-TornNote-Subject-Token` header (`400`), and `> 512 KiB` (`413`) COSE ingress on `/v1/oauth/token`.

## [0.3.5] - 2026-12-09

### Added
- **Klein Bottle Active Defense (`rust/vc-envelope/src/klein_manifold.rs`):** Total non-orientable transition function ($\sigma \in \{+1, -1\}$) eliminating binary `401/403` and timing rejection oracles via calibrated `ConstantTimeTwistPadder` (`500` real `p50 = 5.797 ms` / `p95 = 6.005 ms` / `p99 = 7.156 ms` vs `500` forged `p50 = 5.781 ms` / `p95 = 5.991 ms` / `p99 = 6.012 ms`).
- **Stateless $O(1)$ vs $O(N)$ Bot Labyrinth & Neck:** Wire-identical `203 B` `OpaqueSessionToken` and `416 B` initial `NextChallengeEnvelope`; `10,000`-bot $\times$ `11`-step swarm (`110,000` requests in `2,152.937 ms`, `51,092.995 req/s`) leaves `registry_nullifier_delta = 0` and `296 B` server struct while forcing `87,008 B` cumulative synthetic payload per bot and emitting signed `TrustLogEvent::KleinTrap` + `RevocationDeltaFilter` blocks at `D_neck = 4`.
- **Lean 4 Gate K5 ([`KleinBottle.lean`](lean/TornNoteFormal/KleinBottle.lean)):** Proved `shadow_is_absorbing`, `shadow_zero_registry_pollution`, `real_single_spend_conservation`, and `neck_revocation_termination` (`0 sorry`, `0` custom axioms).
- Added [`docs/KLEIN_BOTTLE_STATE_MACHINE.md`](docs/KLEIN_BOTTLE_STATE_MACHINE.md), [`adversarial_klein_bottle.rs`](rust/vc-envelope/tests/adversarial_klein_bottle.rs), and [`klein_bench.rs`](rust/vc-envelope/examples/klein_bench.rs) (Gates K1–K4).

## [0.3.0] - 2026-12-09

### Added
- **Sound `Plonky3 0.8.0` AIR (`rust/zk-stark/`):** Implemented `TornNoteRatchetAir` over `KoalaBear` and width-16 `Poseidon2` with `TwoAdicFriPcs` (`BLAKE3` default & `SHAKE256` FIPS mode), mathematically binding `(C_0, S_t, N_{t,j}, \eta, t_{\max}, \max_k, \text{aud}, \text{nonce}, \text{channel\_binding})` inside AIR polynomial constraints (`t=365` `BLAKE3`: `7.708 ms` prove / `1.694 ms` verify / `149,959 B` COSE; `SHAKE256`: `22.080 ms` prove / `2.125 ms` verify / `151,779 B` COSE).
- **$O(1)$ Forward-Secret Offline Folding (`EpochStepAir` + `SpendStepAir`):** Constant-size epoch advancement and spend verification (`BLAKE3`: `0.825 ms` fold / `0.846 ms` spend prove / `1.990 ms` verify / `124 KB` RAM / `180,611 B` COSE; `SHAKE256`: `1.311 ms` fold / `1.348 ms` spend prove / `2.288 ms` verify / `124 KB` RAM / `181,447 B` COSE).
- **Adversarial Suites (`SEED=0x544F524E_00000001`):** `audit_bench.rs` and `adversarial_gates_4_5.rs` closing Gate 4 zero-trace exploit, velocity (`j > max_k`), horizon (`t > t_max`), and 1-bit AiTM mutation checks (`40/40` workspace tests).

### Changed
- Tightened `verify_and_spend_vp_channel_bound` as the sole public OpenID4VP settlement entry point in `rust/vc-envelope/src/cose_vcdm.rs`.

### Removed
- Removed the vulnerable hand-rolled `fri_stark.rs` prototype (unconstrained zero-trace AIR bypass and $O(t)$ blowup) and deprecated legacy unbound `verify_and_spend_vp`.

## [0.2.0] - 2026-12-09

### Added
- **Epoch-Window Ring Eviction & `EpochGate` (`rust/nullifier-registry/src/epoch.rs`):** Enforces `[t_now - delta, t_now + delta]` window eviction with atomic boundary rollover (`145,154.823 ops/s` across `10,000` devices, `0` boundary replays, peak `64`/`96` retained buckets over `1,000` rotations) plus pluggable `HardwareCounterEpochGate` / `SequentialVdfEpochGate` against future-epoch pre-computation (`10` steps blocked).
- **Signed CRDT Edge Gossip & Delta CRL/Bloom (`rust/nullifier-registry/src/gossip.rs`):** Ed25519-authenticated partition reconciliation across `10` edge verifiers (`3.025 ms` convergence window), rejecting rogue unsigned nullifiers and flagging compromised `C_0` roots in `RevocationDeltaFilter`.
- **Mandatory AiTM Channel Binding (`rust/vc-envelope/src/models.rs`):** Binds `(aud, nonce, tls-exporter channel_binding)` into canonical `tx_digest` and nullifier derivation (`derive_channel_bound_tx_digest`, `derive_channel_bound_nullifier`).
- **Active Nullification & Curve-Free PQC Foundation:** Added `SignatureSuite::HybridPq` (Ed25519 + `SLH-DSA-SHA2-FORS`), tripwire decoy leaves (`TripwireRevocation.lean`), sliding-window `VelocityPolicyConfig` (`VelocityPolicy.lean`), oblivious `BlindRelay` (`rust/oblivious-relay/`), crash-safe `ShardWal` (`TNWL` CBOR + SHA-256 checksums), and `CurveFreeZKRelation.lean` (`9` Lean 4 modules).

### Deprecated
- Deprecated BN254 Groth16 / BabyJubjub curve-dependent spend proofs ([`docs/releases/v0.1.0/BN254_DEPRECATION_ADVISORY.md`](docs/releases/v0.1.0/BN254_DEPRECATION_ADVISORY.md)), retained only for `v0.1.0` differential benchmarking.

## [0.1.0] - 2026-12-07

### Added
- Verified initial `6` Lean 4 formal modules (`Merkle`, `Authorization`, `SpendStateMachine`, `ZKRelation`, `ShamirGF256`, `TrustLog`) catching `5` specification bugs with zero `sorry`s.
- Locked Lean 4, Rust, Java 21, Node.js, and Circom `2.2.3` runtimes to [`vectors/v1_golden.json`](vectors/v1_golden.json).
- Shipped [`rust/trust-log/`](rust/trust-log/), [`rust/nullifier-registry/`](rust/nullifier-registry/), and [`rust/vc-envelope/`](rust/vc-envelope/) with W3C VCDM 2.0 / RFC 9942 / RFC 9943 support and synchronized `v0.1.0` whitepapers.

[Unreleased]: https://github.com/darshanredkar11/torn-note-cryptography/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/darshanredkar11/torn-note-cryptography/compare/v0.6.0...v1.0.0
[0.6.0]: https://github.com/darshanredkar11/torn-note-cryptography/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/darshanredkar11/torn-note-cryptography/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/darshanredkar11/torn-note-cryptography/compare/v0.2.0...v0.4.0
[0.3.5]: https://github.com/darshanredkar11/torn-note-cryptography/compare/v0.2.0...HEAD
[0.3.0]: https://github.com/darshanredkar11/torn-note-cryptography/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/darshanredkar11/torn-note-cryptography/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/darshanredkar11/torn-note-cryptography/releases/tag/v0.1.0
