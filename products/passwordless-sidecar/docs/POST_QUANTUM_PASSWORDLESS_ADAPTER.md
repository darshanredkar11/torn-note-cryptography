# Post-Quantum Passwordless Adapter (`v0.4.0` · `torn-note-adapter`)

The **Post-Quantum Passwordless Adapter** ([`rust/adapter/`](../rust/adapter/)) wraps `KleinBottleStateMachine` and `verify_and_spend_vp_channel_bound` inside a drop-in **RFC 8693 OAuth 2.0 Token Exchange**, **RFC 7662 Opaque Token Introspection**, and **RFC 9964 (`AKP` / `ML-DSA`)** isolated key-discovery sidecar for Okta, Keycloak, Spring Boot, and Ping Identity.

Legacy enterprise identity stacks break when handed `~190–432 KB` post-quantum `AuthorizationVp` COSE envelopes (`432,441 B` in `v1.0.0` `130`-bit FRI folded vectors) or RFC 9964 `kty: "AKP"` JWK sets, and fail-fast HTTP `401/403` endpoints leak rejection timing oracles to autonomous AI red-team bots. `torn-note-adapter` isolates heavy PQC verification at the sidecar perimeter and projects every login onto a compact `271 B` (`203 B` CBOR) sealed bearer token and constant `200 OK` Klein Bottle wire envelope.

> **`v1.0.0` Security Hardening:** Challenges are now stateless `K_trap`-authenticated `300s`-expiring nonces (zero pre-auth challenge FIFO eviction DoS), bearer tokens seal claims statelessly inside the fixed `203 B` frame for cross-replica introspection (`300s` TTL), `real_sessions` is bounded (`MAX_CACHED_REAL_SESSIONS = 16,384`), malformed `channel_binding` returns `400 Bad Request`, live `RevocationDeltaFilter` + `TrustLog` revocations apply immediately, and `/v1/envoy/ext-authz` fails closed (`200 OK` only on `active == true`).

---

## How It Works With OAuth (No Per-Request Token Bloat)

Torn Note does **not** run a `Plonky3` STARK proof or touch `NullifierRegistry` on every ordinary microservice API call:

- **Tier 1 (Login & Refresh Replacement):** Burns `1` pre-expired Torn Note leaf at login and every 5–15 minute session rotation via RFC 8693 (`POST /v1/oauth/token`), completely eliminating static, replayable OAuth refresh tokens.
- **Tier 2 (99% of Normal API Calls):** Downstream APIs and mobile clients reuse the compact `271 B` (`< 300 B`) OAuth Access Token verified via fast RFC 7662 introspection (`165,729.824 req/s`, zero STARK proving, zero `NullifierRegistry` writes).
- **Tier 3 (High-Risk Step-Up Actions):** Sensitive mutations (wire transfers, role escalations, SSH/KMS unlocks) burn `1` extra Torn Note leaf bound cryptographically to that specific action digest and TLS channel.

---

## 1. End-to-End Sidecar Protocol Flow

```mermaid
sequenceDiagram
    autonumber
    participant Client as PQC Authenticator / Wallet
    participant Adapter as torn-note-adapter (v0.4.0)
    participant Klein as KleinBottleStateMachine
    participant Shard as NullifierRegistry
    participant RP as Legacy RP (Spring / Keycloak / Okta)

    Client->>Adapter: POST /v1/auth/challenge { aud, channel_binding }
    Adapter-->>Client: 200 OK { nonce, epoch_t, delta, base_action_digest_hex, hash_profiles }

    Note over Client,Adapter: Strict POST-Body Binary Ingress (application/cose or form subject_token)
    Client->>Adapter: POST /v1/oauth/token (AuthorizationVp COSE proof, aud, nonce, tls-exporter)
    Adapter->>Adapter: Check bounded FIFO pending_challenges (consume fresh nonce; unknown/replayed -> sentinel)
    Adapter->>Klein: transition(vp_cose, ctx, &mut registry)

    alt Valid Plonky3 STARK + Channel Binding + Fresh Nonce + EpochWindow (sigma = +1)
        Klein->>Shard: commit_in_window(eta, tx_digest, batch_id)
        Adapter->>Adapter: Record RealSessionClaims (ONLY on sigma = +1)
    else Replay / AiTM Mutation / Forged STARK / Expired Epoch (sigma = -1)
        Note over Klein,Shard: ZERO NullifierRegistry writes · ZERO session heap allocations · Twist Padder matched
    end

    Adapter-->>Client: 200 OK { access_token (271 B), issued_token_type, token_type: "Bearer", expires_in: 300, next_challenge (555 B) }

    alt Honest Resource Server (Authenticated RP secret)
        RP->>Adapter: POST /v1/oauth/introspect (Bearer access_token)
        Adapter-->>RP: sigma = +1 -> { active: true, sub, aud, pqc_profile } | sigma = -1 -> { active: false }
    else Unauthenticated Bot Probing /introspect
        Client->>Adapter: POST /v1/oauth/introspect (token)
        Adapter->>Klein: advance_shadow_session (O(1) RAM, O(2^d) labyrinth)
        Adapter-->>Client: 200 OK { active: false, next_token, next_challenge, labyrinth_context }
    end
```

---

## 2. Endpoint Specifications & Invariants

### 2.1 `POST /v1/auth/challenge`
- **Request:** JSON `{ "aud": "<relying_party_origin>", "channel_binding": "<32-byte tls-exporter hex or b64url>" }`.
- **Response (`200 OK`):** Fresh cryptographic `nonce` (`tn4_<b64u>`), `epoch_t`, `delta`, canonical `base_action_digest_hex`, `hash_profiles: ["BLAKE3", "SHAKE256"]`, `d_neck`, and `expires_in: 300`.
- **Stateless Keyed Anti-Replay State (`v1.0.0`):** Issued nonces are authenticated statelessly under `K_trap` (`nonce_bytes || issued_at_ms || expires_at_ms || mac_tag`, enforcing real wall-clock `300s` expiry), consuming **`0` bytes** of pre-auth server heap against unauthenticated challenge floods. Only consumed challenges are recorded in a TTL-swept `spent_challenges` set inside `exchange_token`; expired or replayed nonces twist silently to $\sigma = -1$ without touching `NullifierRegistry`.

### 2.2 `POST /v1/oauth/token` (RFC 8693 + Klein Bottle Edge)
- **Strict POST-Body Binary Ingress Only:**
  - Rejects non-`POST` methods with `405 Method Not Allowed`.
  - Rejects `subject_token` / `vp` / `cose_vp` in URL query strings (`400 ForbiddenQueryIngress`).
  - Rejects `Cookie`, `Authorization`, or `X-TornNote-Subject-Token` headers (`400 ForbiddenHeaderOrCookieIngress`).
  - Enforces `MAX_ADAPTER_BODY_BYTES = 524,288` (`512 KiB`, returning `413 Payload Too Large` above cap).
  - Accepts `Content-Type: application/cose` (raw binary `AuthorizationVp` POST body + `X-TornNote-{Audience,Nonce,Channel-Binding}` headers) or `Content-Type: application/x-www-form-urlencoded` (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token_type=urn:torn-note:params:oauth:token-type:cose-vp`).
- **Zero `401/403` Oracle:** Both $\sigma = +1$ and $\sigma = -1$ paths return `200 OK` with identical JSON key layout and exact `271 B` (`< 300 B`) `access_token` + `555 B` (`416 B` raw CBOR) `next_challenge`.

### 2.3 `POST /v1/oauth/introspect` (RFC 7662 + Resource Server Isolation)
- **Authenticated Resource Servers** (verified via constant-time secret check on `Authorization: Bearer <rp_secret>` or `X-TornNote-RP-Auth`):
  - $\sigma = +1$ (either local `real_sessions` hit or statelessly decrypted/authenticated `203 B` `OpaqueSessionToken` across any replica sharing `KeyRing`, enforcing `now_ms < expires_at_ms`) returns `{ "active": true, "sub", "aud", "scope", "pqc_profile", "epoch_t" }`.
  - $\sigma = -1$ (expired, shadow, or tampered MAC) steps `advance_shadow_session` statelessly (`0` registry mutations, `0` session allocations) and **always** returns `{ "active": false }`.
- **Unauthenticated / Bot Probes:** Never receive `"active": true` even when presenting a valid token; on $\sigma = -1$, responses advance the stateless shadow labyrinth until `depth >= D_neck` emits `TrustLogEvent::KleinTrap` (adding to `RevocationDeltaFilter` **only** when `provenance_verified == true` per `GAP-007`).

### 2.4 Isolated JWKS Discovery (`/.well-known/jwks.json` vs `/.well-known/jwks-pqc.json`)
- **`GET /.well-known/jwks.json`:** Serves **only** classical `OKP` (`crv: "Ed25519"`, `alg: "EdDSA"`) JWKs so legacy OIDC libraries (Nimbus JOSE+JWT, older Spring Security / Keycloak parsers) never crash on `AKP`.
- **`GET /.well-known/jwks-pqc.json`:** Opt-in RFC 9964 Algorithm Key Pair (`kty: "AKP"`, `alg: "ML-DSA-65"` and `"ML-DSA-44"`, `pub`) discovery endpoint cleanly separated from classical JWKS—emitted strictly when genuine FIPS 204 (`1952 B` / `1312 B`) public keys are configured (`TrustLog` witnesses use `XMSS-MT-SHA2-FORS-H16`).

---

## 3. Verified Adversarial Gates (`SEED=0x544F524E_00000004`)

Executed after final edit (`0` warnings across all crates):

```sh
cd rust && SEED=0x544F524E_00000004 CARGO_INCREMENTAL=0 RUSTFLAGS="-C debuginfo=0" cargo test --offline -p torn-note-adapter --all-targets
cd rust && SEED=0x544F524E_00000004 CARGO_INCREMENTAL=0 cargo run --offline --release --example adapter_bench
```

| Gate | Invariant Verified | Outcome | Observed Evidence |
|---|---|---|---|
| **Gate A1** | RFC 8693 wire indistinguishability (`100` valid vs `100` replays/AiTM/forged) | **PASS** | `200/200` HTTP `200 OK`; `access_token = 271 B`, `next_challenge = 555 B` identically; `-1` writes to registry/session cache = `0` |
| **Gate A2** | Header budget (`< 300 B`), POST-body-only ingress & RFC 9964 JWKS isolation | **PASS** | `190,651 B` COSE VP accepted via `application/cose` POST body (`access_token = 271 B`); `GET`/query/`Authorization`/`Cookie`/`>512 KiB` rejected (`405`/`400`/`413`); `jwks.json` excludes `AKP`; `jwks-pqc.json` serves `ML-DSA-65`/`ML-DSA-44` |
| **Gate A3** | Resource server privilege isolation + Neck CRL revocation at `D_neck = 4` | **PASS** | Honest RP gets `active: true` only on `+1` and `active: false` on `-1`; unauthenticated `+1` probe gets `active: false`; `-1` bot probe escalates labyrinth & triggers `TrustLog` + `RevocationDeltaFilter` at `d = 4` |
| **Gate A4** | `--release` throughput & timing parity (`500` real vs `500` shadow) | **PASS** | `POST /v1/oauth/token`: $\sigma = +1$ `p50=6.092 ms`, `p95=6.288 ms`, `p99=6.846 ms` \| $\sigma = -1$ `p50=6.121 ms`, `p95=6.398 ms`, `p99=6.940 ms` (`162.855 req/s`)<br>`POST /v1/oauth/introspect`: $\sigma = +1$ `p50=0.003 ms`, `p95=0.004 ms` \| $\sigma = -1$ `p50=0.007 ms`, `p95=0.007 ms` (`165,729.824 req/s`, `-1 delta = (0, 0)`) |
| **Gate A5** | Lean 4 Formal Proof Gate (`0` `sorry`, `0` custom axioms) | **PASS** | `cd lean && lake clean && lake build` (`26` jobs, `0` warnings); all 4 theorems verified with standard Lean axioms only (Section 3.1) |

### 3.1 Gate A5 — Lean 4 Formal Proof Verification (`PasswordlessAdapter.lean`)

The RFC 8693 token-exchange handler, RFC 7662 introspection isolation, POST-body-only ingress enforcement, and RFC 9964 JWKS separation are formalized in [`lean/TornNoteFormal/PasswordlessAdapter.lean`](../lean/TornNoteFormal/PasswordlessAdapter.lean) with **zero `sorry`s** and **zero custom axioms**:

```sh
cd lean && lake clean && lake build
```

Exact `#print axioms` audit output across all four Gate A5 theorems:

| Theorem | Invariant Formally Proved | Exact `#print axioms` Output |
|---|---|---|
| `no_401_403_oracle_on_token_exchange` | Any `IngressLocation.Body` request returns `http_status = 200` and fixed wire sizes (`271 B` / `555 B` / `256 B`) across both `Orientation.Real` and `Orientation.Shadow` | `[propext, Classical.choice, Quot.sound]` |
| `shadow_token_never_active_on_honest_introspect` | Every `Orientation.Shadow` token produces `active = false` on `HonestResourceServer` RFC 7662 introspection | `[propext]` |
| `header_and_query_ingress_never_mutates_registry` | Any `Header` or `Query` request leaves `state.registry` unchanged, returns `400`, and never mints `Orientation.Real` | `[propext]` |
| `jwks_pqc_isolation_preserves_legacy_parser` | `LegacyJwks` (`/.well-known/jwks.json`) never emits `AKP` (`OKP` only); `PqcJwks` (`/.well-known/jwks-pqc.json`) exclusively serves `AKP` / `ML-DSA` keys | `[propext]` |

---

## 4. Enterprise IAM Integration Snippets (Spring Boot / Keycloak / OIDC)

1. **Spring Boot Resource Server (`application.yml`):** Point OAuth2 opaque token introspection directly at the sidecar—never altering legacy JWT parsers or header size limits (`271 B` Bearer token):
   ```yaml
   spring:
     security:
       oauth2:
         resourceserver:
           opaquetoken:
             introspection-uri: https://torn-note-adapter.internal/v1/oauth/introspect
             client-id: spring-resource-server
             client-secret: ${TORN_NOTE_RP_SECRET}
   ```
2. **Keycloak / Okta External IdP Broker:** Register `/.well-known/jwks.json` (classical `OKP`) for legacy token validation and opt-in PQ verifiers onto `/.well-known/jwks-pqc.json` (`kty: "AKP"`, `ML-DSA-65` / `ML-DSA-44`), while exchanging client logins through `POST /v1/oauth/token` (`Content-Type: application/cose`).
3. **Standalone Regression & Benchmark Commands:**
   ```sh
   cd rust && SEED=0x544F524E_00000004 CARGO_INCREMENTAL=0 RUSTFLAGS="-C debuginfo=0" cargo test --offline -p torn-note-adapter --all-targets
   cd rust && SEED=0x544F524E_00000004 CARGO_INCREMENTAL=0 cargo run --offline --release --example adapter_bench
   ```
