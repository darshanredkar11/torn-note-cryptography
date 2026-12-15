# Developer Integration Guide (`v0.6.0`)

This guide shows application and IAM developers how to drop **`torn-note-server`** in front of an existing backend (Spring Boot, Keycloak, Okta, Express, FastAPI, or Go) in **under 15 minutes** without rewriting business logic or sending bulky post-quantum proofs on every microservice request.

---

## 1. Mental Model: Two-Tier OAuth Replacement

You do **not** attach a `150 KB` post-quantum STARK proof to every CRUD API call:

```mermaid
sequenceDiagram
    participant App as Mobile / Web Client
    participant Sidecar as torn-note-server (Edge)
    participant API as Your Resource API (Spring / Node / Go)

    Note over App,Sidecar: Tier 1 — Login / Refresh / Step-Up (Rare)
    App->>Sidecar: POST /v1/auth/challenge { aud, channel_binding }
    Sidecar-->>App: { nonce, epoch_t, delta, d_neck }
    App->>Sidecar: POST /v1/oauth/token (POST body: COSE VP <= 512 KiB)
    Sidecar-->>App: 200 OK { access_token: <271 B opaque>, expires_in: 300 }

    Note over App,API: Tier 2 — 99% of Normal API Requests (Fast)
    App->>API: Authorization: Bearer <271 B access_token>
    API->>Sidecar: POST /v1/oauth/introspect (X-TornNote-RP-Auth)
    Sidecar-->>API: { active: true, sub, aud, scope, pqc_profile }
```

- **Tier 1 (Login, 5–15 min Refresh, Sensitive Step-Up):** Burns 1 single-use Torn Note leaf and exchanges it via RFC 8693 (`POST /v1/oauth/token`) for a **compact `271 B` (`< 300 B`) Bearer token** safe for HTTP headers and cookies.
- **Tier 2 (Every Regular API Call):** Existing microservices validate that opaque Bearer token via RFC 7662 (`POST /v1/oauth/introspect`) — verified in `p50 = 0.003 ms` (`165,729.824 req/s`).

---

## 2. Hard Client Ingress Rule (`POST`-Body Only)

Never place `subject_token` or COSE presentations in URL query strings, cookies, or `Authorization` headers (`torn-note-server` enforces strict `400` / `405` rejection on non-body COSE ingress to protect proxy logs and header limits):

```bash
# 1. Request a fresh TLS channel-bound challenge
curl -sS -X POST http://localhost:8080/v1/auth/challenge \
  -H "Content-Type: application/json" \
  -H "X-Tenant-Id: default" \
  -d '{"aud":"https://app.example.com","channel_binding":"<64-char hex tls-exporter>"}'

# 2. Exchange COSE AuthorizationVp in POST body (application/cose or form-urlencoded)
curl -sS -X POST http://localhost:8080/v1/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -H "X-Tenant-Id: default" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token_type=urn:torn-note:params:oauth:token-type:cose-vp" \
  --data-urlencode "subject_token=<base64url COSE VP>" \
  --data-urlencode "audience=https://app.example.com" \
  --data-urlencode "nonce=<nonce from challenge>" \
  --data-urlencode "channel_binding=<64-char hex tls-exporter>"
```

**Important for Frontend & SDK Authors:** `POST /v1/oauth/token` intentionally returns `HTTP 200 OK` even for invalid/expired proofs (routing probes onto the Klein Bottle shadow manifold). Always check user session validity from your **authenticated backend Resource Server** via `POST /v1/oauth/introspect`, never by parsing client-side HTTP status on `/v1/oauth/token`.

---

## 3. Resource Server Introspection Snippets

Your backend authenticates itself to `torn-note-server` via `X-TornNote-RP-Auth: $TORN_RP_SECRET`:

### Spring Security / Java
```java
var client = HttpClient.newHttpClient();
var req = HttpRequest.newBuilder(URI.create("http://torn-note-server:8080/v1/oauth/introspect"))
    .header("Content-Type", "application/json")
    .header("X-Tenant-Id", tenantId)
    .header("X-TornNote-RP-Auth", System.getenv("TORN_RP_SECRET"))
    .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + bearerToken + "\"}"))
    .build();
// Trust session ONLY if response JSON has "active": true.
```

### Node.js / Express
```js
const r = await fetch("http://torn-note-server:8080/v1/oauth/introspect", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-Tenant-Id": req.headers["x-tenant-id"] || "default",
    "X-TornNote-RP-Auth": process.env.TORN_RP_SECRET,
  },
  body: JSON.stringify({ token: bearerToken }),
});
const { active, sub, scope } = await r.json();
if (!active) return res.status(401).end();
```

---

## 4. JWKS Discovery (Legacy vs. PQC Isolation)

- **Legacy OIDC / JWT Libraries (Nimbus JOSE+JWT, Spring `JwtDecoder`):** Point them at `GET /.well-known/jwks.json`. It returns **only `kty: "OKP"` (`Ed25519`)** keys so existing parsers never crash on post-quantum key types.
- **PQC-Capable Verifiers (RFC 9964):** Point them at `GET /.well-known/jwks-pqc.json` for `kty: "AKP"` (`ML-DSA-65` / `ML-DSA-44`) keys.
- Both endpoints include overlapping active + non-retired previous `kid`s during rotation.

---

## 5. Reference Client Bindings

Java 21 and Node.js 20+ golden-vector reference implementations are maintained under [`implementations/`](../../implementations/README.md):
- **Node.js:** `cd implementations/node && npm test`
- **Java 21 + Spring Business Identity Wallet:** [`implementations/java/`](../../implementations/java/)
