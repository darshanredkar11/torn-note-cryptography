# Product: PQC Single-Pass Passwordless Sidecar (`products/passwordless-sidecar`)

Drop-in RFC 8693 Token Exchange, RFC 7662 Opaque Token Introspection, RFC 9964 Isolated `AKP` JWKS, Envoy `ext_authz`, and Multi-Language SDK stack fronted by `KleinBottleStateMachine` and replicated over `torn-note-mesh`.

## Directory Layout

- [`src/adapter/`](src/adapter/) — `torn-note-adapter` crate (`POST /v1/auth/challenge`, `POST /v1/oauth/token`, `POST /v1/oauth/introspect`, `/v1/envoy/ext-authz`, isolated JWKS)
- [`src/server/`](src/server/) — `torn-note-server` multi-tenant HTTP proxy (fail-closed `TORN_SECRETS_DIR`, `TORN_WAL_DIR` recovery, default `6,000 µs` twist padder, `/mesh/v1/*`, `/readyz`, `/metrics`, `/admin/v1/*`)
- [`src/sdk-core/`](src/sdk-core/) — Audited client facade & hardened `extern "C"` C-ABI / UniFFI library (`libtorn_note_sdk_core`)
- [`src/deploy/`](src/deploy/) — Distroless non-root `Dockerfile`, Kubernetes Helm Chart, and Envoy `ext_authz` Docker Compose setup
- [`src/sdks/`](src/sdks/) — TypeScript/WASM, Java 22 FFM / Spring Boot filter, Swift, Kotlin, and Python bindings
- [`docs/`](docs/) — [`WIRE_CONTRACT_V1.md`](docs/WIRE_CONTRACT_V1.md), [`POST_QUANTUM_PASSWORDLESS_ADAPTER.md`](docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md), and role guides (`guides/{DEVELOPERS,DEVOPS,SRE,CTO_EXECUTIVE_BRIEF}.md`)
