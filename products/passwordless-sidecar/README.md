# Product: PQC Single-Pass Passwordless Sidecar (`products/passwordless-sidecar`)

Drop-in **FIDO2/WebAuthn $\to$ PQC Single-Pass Sidecar** over RFC 8693 Token Exchange, RFC 7662 Opaque Token Introspection, RFC 9964 Isolated `AKP` JWKS, fail-closed Envoy `ext_authz`, and 1-RTT $\Psi_t$ mesh convergence (`torn-note-server` + `torn-note-adapter` + `torn-note-sdk-core`).

## End-to-End Authentication Pipeline
1. **FIDO2/WebAuthn Binding (`sdk-core`):** Binds hardware-backed authenticator assertions (`authData || clientDataHash` scoped to `rp_id`) via `derive_fido2_channel_binding` / `torn_note_sdk_derive_fido2_channel_binding` into the 32-byte `cb` anchor alongside `aud`, `tn4_` `nonce`, and `tx_digest`.
2. **Forward-Secret PQC Capability Mint:** `enroll_device_with_hw_gate` immediately erases root seed $S_0$ (`s0_raw` absent), ratchets epochs $S_t \to S_{t+1}$ under a checkpoint-bound `HardwareCounterEpochGate`, and mints single-use `Plonky3FoldedSpend` (`128`-bit blinded FRI KoalaBear Poseidon2 STARK) or compact Hash-Native presentations.
3. **Edge Filter + Token Exchange:** `POST /v1/oauth/token` validates all 4 anchors and routes invalid/replayed/decoyed probes onto $\sigma = -1$ with fixed `203 B` raw (`271 B` base64url) `OpaqueSessionToken` framing and calibrated `6,000 µs` twist padding.
4. **Cross-Replica & Envoy `ext_authz`:** `POST /v1/oauth/introspect` and `GET /v1/envoy/ext-authz/*` verify cross-replica BLAKE3 Encrypt-then-MAC tokens fail-closed (`200 OK` iff $\sigma = +1$; `401 Unauthorized` on all $\sigma = -1$ shadow tokens), while `torn-note-mesh` replicates `(note_epoch, SpendReceipt)` and surgical decoys in 1-RTT.

## Directory Layout
- [`src/adapter/`](src/adapter/) — `torn-note-adapter` crate (`POST /v1/auth/challenge`, `POST /v1/oauth/token`, `POST /v1/oauth/introspect`, `/v1/envoy/ext-authz`, isolated JWKS)
- [`src/server/`](src/server/) — `torn-note-server` multi-tenant HTTP proxy (fail-closed `TORN_SECRETS_DIR`, `TORN_WAL_DIR` recovery, default `6,000 µs` twist padder, `/mesh/v1/*`, `/readyz`, `/metrics`, `/admin/v1/*`)
- [`src/sdk-core/`](src/sdk-core/) — Audited client facade & hardened `extern "C"` C-ABI / UniFFI library (`libtorn_note_sdk_core`) including `torn_note_sdk_derive_fido2_channel_binding`
- [`src/deploy/`](src/deploy/) — Distroless non-root `Dockerfile`, Kubernetes Helm Chart, and Envoy `ext_authz` Docker Compose setup
- [`src/sdks/`](src/sdks/) — TypeScript/WASM, Java 22 FFM / Spring Boot filter, Swift, Kotlin, and Python bindings
- [`docs/`](docs/) — [`WIRE_CONTRACT_V1.md`](docs/WIRE_CONTRACT_V1.md), [`POST_QUANTUM_PASSWORDLESS_ADAPTER.md`](docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md), and role guides (`guides/{DEVELOPERS,DEVOPS,SRE,CTO_EXECUTIVE_BRIEF}.md`)