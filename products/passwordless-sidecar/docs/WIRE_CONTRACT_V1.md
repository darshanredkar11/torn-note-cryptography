# Torn Note `v1` Wire Contract Specification (Frozen GA)

**Status:** Frozen (`v1.0.0` GA)  
**Golden Vector Artifact:** [`spec/v1-golden-vectors.json`](../spec/v1-golden-vectors.json) (`SEED=0x544F524E_00001000`)  
**Scope:** Canonical CBOR/COSE binary tags, Klein Bottle wire frame invariants, `Plonky3` STARK payloads, HTTP/OAuth 2.0 edge schemas, JWKS isolation, and Mesh/Admin contracts.

---

## 1. Domain Separators & Identifiers

| Symbol | Formula (Exact Domain Prefix + Encoding) | Output Size |
|---|---|---:|
| **`LeafAddress`** | `BLAKE3("TORN-LEAF-ADDR/v5\0" \|\| be32(\|aud\|) \|\| aud \|\| be32(\|route_scope\|) \|\| route_scope \|\| be64(epoch_t) \|\| be64(leaf_idx))` | `32 B` |
| **`NodeId`** | `BLAKE3("TORN-NODE/v6\0" \|\| pk_node_32)` | `32 B` |
| **`Psi_t`** | `BLAKE3("TORN-PSI-ROOT/v1" \|\| be64(epoch_t) \|\| merkle(sorted(N_t)) \|\| merkle(sorted(D_t)) \|\| crl_root)` (`TORN-PSI-LEAF/v1`, `TORN-PSI-NODE/v1`) | `32 B` |
| **`tx_digest` (AiTM)** | `SHA-256("TORN-NOTE/aitm-tx-bind/v2\0" \|\| len_prefixed(aud, nonce, channel_binding, base_action_digest))` | `32 B` |
| **`aud_digest`** | `SHA-256("TORN-NOTE/v3/aud-digest\0" \|\| be32(\|aud\|) \|\| aud)` | `32 B` |
| **`nonce_digest`** | `SHA-256("TORN-NOTE/v3/nonce-digest\0" \|\| be32(\|nonce\|) \|\| nonce)` | `32 B` |

---

## 2. Frozen CBOR / COSE Binary Tags & Envelopes

All verifiable credentials and presentations use **RFC 9052 tagged `COSE_Sign1` (CBOR Tag `18`)** with `EdDSA` (`alg = -8`) or hybrid post-quantum evidence.

### 2.1 Credential & Presentation Envelopes

| Artifact | CBOR Tag | Protected Header (`coset`) | Payload Struct (`serde_cbor` / `ciborium`) |
|---|---|---|---|
| **`DelegationVc`** | `18` (`COSE_Sign1`) | `{ 1: -8 (EdDSA), 3: "application/vc+cose", 4: <did:key bytes> }` | `DelegationVcPayload` (`@context`, `type: ["VerifiableCredential", "TornNoteDelegationCredential"]`, `issuer`, `validFrom`, `validUntil`, `credentialSubject`, `evidence`) |
| **`BatchManifestVc`** | `18` (`COSE_Sign1`) | `{ 1: -8 (EdDSA), 3: "application/vc+cose", 4: <did:key bytes> }` | `BatchManifestVcPayload` (`@context`, `type: ["VerifiableCredential", "TornNoteBatchManifestCredential"]`, `issuer`, `validFrom`, `validUntil`, `credentialSubject`, `evidence`) |
| **`AuthorizationVp`** | `18` (`COSE_Sign1`) | `{ 1: -8 (EdDSA), 3: "application/vp+cose", 4: <did:key bytes> }` | `AuthorizationVpPayload` (`@context`, `type: ["VerifiablePresentation", "TornNoteAuthorizationPresentation"]`, `holder`, `nonce`, `aud`, `channelBinding: [u8; 32]?`, `verifiableCredential: [DelegationVc, BatchManifestVc]`, `tornNoteAuthorization: InnerTornNoteProof`) |
| **RFC 9942 Receipt** | `18` (`COSE_Sign1`) | `{ 1: -8 (EdDSA), 4: <origin bytes>, 395 (vds): 1 (RFC9162_SHA256) }` | Detached (`null` payload signing `Checkpoint::canonical_bytes()`); Unprotected Header `{ 396 (vdp): VdpInclusionProof }` |

### 2.2 `InnerTornNoteProof.spendProof` (`SpendProofV2` Enum)

Inside `InnerTornNoteProof`, `spend_proof` encodes the CBOR enum `SpendProofV2`:
1. **`SpendProofV2::Plonky3Ratchet { proof: RatchetSpendProof, epoch_t: u32, note_j: u32, t_max: u32, max_k: u32 }`** — Full `TornNoteRatchetAir` proof over KoalaBear `Poseidon2` with selectable `OuterHash` (`Blake3` default, `Shake256` FIPS mode).
2. **`SpendProofV2::Plonky3FoldedSpend { checkpoint: EpochCheckpoint, spend_proof: RatchetSpendProof, note_j: u32 }`** — $O(1)$ forward-secret epoch checkpoint (`c0`-bound hardware gate + constrained `note_j`) + single inner note proof (`128`-bit conjectured, blinded: `log_blowup = 3`, `num_queries = 44`, `pow_bits = 4`, postcard-encoded inside the `proof_cbor` byte string; about `470 KB` folded VP in `spec/v1-golden-vectors.json`).

### 2.3 Fixed-Length Klein Bottle Wire Frames ($\sigma \in \{+1, -1\}$)

Wire byte lengths MUST remain strictly identical across $\sigma = +1$ (Real) and $\sigma = -1$ (Shadow):

| Struct | CBOR Fields | Exact Raw CBOR Size | `base64url` (no-pad) |
|---|---|---:|---:|
| **`OpaqueSessionToken`** | `{ nonce: bstr(16), ciphertext: bstr(128), tag: bstr(32) }` | **`203 B`** | **`271 B`** (`< 300 B`) |
| **`NextChallengeEnvelope`** | `{ protocol_version: u16, next_epoch_hint: u64, challenge_nonce: bstr(32), context_salt: bstr(32), delegation_scope_blob: bstr(256) }` | **`416 B`** | **`555 B`** (initial `d=0`) |

---

## 3. Frozen HTTP / OAuth 2.0 Edge Schemas

All tenant-scoped endpoints enforce bounded concurrency (`TORN_MAX_CONCURRENT_REQUESTS=256`), `5s` Slowloris socket timeouts, bounded header caps (`4096 B` request line, `64` headers, `16384 B` total headers -> `431`), HTTP smuggling rejection (`400` on duplicate `Content-Length` or `Transfer-Encoding`), `X-Tenant-Id` routing (defaults to configured `default_tenant`), and `Cache-Control: no-store`. Maximum ingress body cap is **`MAX_ADAPTER_BODY_BYTES = 1,048,576` (`1 MiB`)** (`413 Payload Too Large` above cap). All `/v1/*` routes enforce `!mesh_ready -> 503 Service Unavailable`.

> **Audit Update (`v1.0.0` Wave 1–3):** `POST /v1/auth/challenge` issues stateless `K_trap`-authenticated `300s`-expiring nonces (zero pre-auth server map allocations); `OpaqueSessionToken` seals session claims statelessly inside its fixed `203 B` (`271 B` b64url) Encrypt-then-MAC frame for cross-replica introspection with `300s` expiry; `/v1/envoy/ext-authz` provides fail-closed Envoy verification (`200 OK` strictly on `active == true`, `401` otherwise).

### 3.1 `POST /v1/auth/challenge`
- **Request (`application/json`):**
  ```json
  {
    "aud": "https://api.enterprise.example",
    "channel_binding": "<64-hex or 43-char b64url tls-exporter 32B digest>"
  }
  ```
- **Response (`200 OK`, `application/json`):**
  ```json
  {
    "nonce": "tn4_<base64url(24B)>",
    "epoch_t": 1,
    "delta": 5,
    "base_action_digest_hex": "<64-hex>",
    "hash_profiles": ["BLAKE3", "SHAKE256"],
    "d_neck": 4,
    "expires_in": 300
  }
  ```

### 3.2 `POST /v1/oauth/token` (RFC 8693 + Klein Edge)
- **Strict POST-Body Ingress Guard:**
  - `GET`/non-`POST` $\to$ `405 Method Not Allowed` (`post_body_required`)
  - Query string containing `subject_token`, `vp`, or `cose_vp` $\to$ `400 Bad Request` (`forbidden_query_ingress`)
  - Presence of `Cookie`, `Authorization`, or `X-TornNote-Subject-Token` header $\to$ `400 Bad Request` (`forbidden_header_or_cookie_ingress`)
  - Media type not in `{application/cose, application/x-www-form-urlencoded}` $\to$ `415 Unsupported Media Type`
  - Unhydrated mesh replica (`!mesh_ready`) $\to$ `503 Service Unavailable` (`mesh_hydration_pending`)
- **Form Ingress Fields (`application/x-www-form-urlencoded`):**
  - `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`
  - `subject_token_type=urn:torn-note:params:oauth:token-type:cose-vp`
  - `subject_token=<b64url(AuthorizationVp COSE_Sign1 bytes)>`
  - `audience=<aud>`, `nonce=<tn4_...>`, `channel_binding=<32B hex|b64url>`
  - Optional: `pqc_profile` (`plonky3-blake3` | `plonky3-shake256`), `epoch_t`, `leaf_addr`, `leaf_idx`, `leaf_ttl`.
- **Binary Ingress (`application/cose`):** Raw COSE `AuthorizationVp` in body with `X-TornNote-Audience`, `X-TornNote-Nonce`, `X-TornNote-Channel-Binding` headers.
- **Response (`200 OK` ALWAYS across $\sigma = +1$ and $\sigma = -1$):**
  ```json
  {
    "access_token": "<271-char base64url OpaqueSessionToken>",
    "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
    "token_type": "Bearer",
    "expires_in": 300,
    "next_challenge": "<555-char base64url NextChallengeEnvelope>"
  }
  ```

### 3.3 `POST /v1/oauth/introspect` (RFC 7662)
- **Request (`application/json` or `application/x-www-form-urlencoded`):** `{ "token": "<271 B access_token>" }` + Resource Server auth header `X-TornNote-RP-Auth: <secret>`.
- **Authenticated Resource Server Responses:**
  - $\sigma = +1$ valid active token $\to$ `200 OK`: `{ "active": true, "sub": "urn:torn-note:c0:<hex>", "aud": "...", "scope": "...", "pqc_profile": "...", "epoch_t": 1 }`
  - $\sigma = -1$ shadow / malformed / wrong-RP $\to$ `200 OK`: `{ "active": false }` (zero shadow privilege escalation; overlapping `KeyRing` fallback verifies prior non-retired `kid`s seamlessly).

### 3.4 Isolated JWKS Discovery (`/.well-known/jwks.json` vs `/.well-known/jwks-pqc.json`)
- **`GET /.well-known/jwks.json`:** Legacy RFC 7517 `{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"...","x":"..."}]}` (`AKP` keys strictly excluded).
- **`GET /.well-known/jwks-pqc.json`:** RFC 9964 `{"keys":[{"kty":"AKP","alg":"ML-DSA-65","use":"sig","kid":"...","pub":"..."}, ...]}` — emitted strictly when genuine FIPS 204 `ML-DSA-65` (`1952 B`) / `ML-DSA-44` (`1312 B`) public keys are configured (`TrustLog` witnesses use `XMSS-MT-SHA2-FORS-H16`).

### 3.5 Operations, Envoy, Mesh Readiness & Surgical Admin Endpoints

| Endpoint | Response Contract |
|---|---|
| `GET /healthz` | Lock-free `200 OK` `{ "status": "ok", "service": "torn-note-server", "version": "1.0.0", "node_id_hex": "<64-hex>" }` |
| `GET /readyz` | Lock-free `503 Service Unavailable` while `!mesh_ready` (no tenant enumeration leak); `200 OK` `{ "status": "ready", ... }` once live 1-RTT $\Psi_t$ hydration matches cluster |
| `GET /metrics` | Requires `Authorization: Bearer <TORN_METRICS_TOKEN>` (or `<TORN_ADMIN_TOKEN>`, `401` otherwise); escaped Prometheus `0.0.4` labels |
| `POST /admin/v1/decoy-leaf` | Requires `Authorization: Bearer <TORN_ADMIN_TOKEN>` (`401` otherwise); body `{ tenant_id?, leaf_addr_hex \| (aud, route_scope, leaf_idx), epoch_t? }` |
| `GET /admin/v1/siem` | Requires `Authorization: Bearer <TORN_ADMIN_TOKEN>` (`401` otherwise); JSON array of `SiemEvent` records |
| `GET / POST /v1/envoy/ext-authz` | Fail-closed Envoy gateway check (`200 OK` strictly when Bearer introspects `active: true`, `401 Unauthorized` otherwise) |
| `POST /mesh/v1/{reconcile,state-merge,decoy-sync,nullifier-sync,note-claim}` | Internal cluster endpoints. Requests and answers both carry `X-TornNote-Mesh-Auth` (see [Mesh Message Authentication](#mesh-message-authentication-x-tornnote-mesh-auth)) |

## Post-Quantum Login Proof (`pq_proof`)

Required by `torn-note-server` on `POST /v1/oauth/token`, as a base64url form field or, for `application/cose` bodies, the `X-TornNote-PQ-Proof` header. All signatures are ML-DSA-65 (FIPS 204). Fixed layout, 8,642 bytes:

| Bytes | Field |
|---|---|
| 32 | `C_0` |
| 32 | Ed25519 key attesting this device's epoch counter |
| 8 | Expiry, Unix ms, big-endian |
| 1952 | Device ML-DSA-65 public key |
| 3309 | Issuer signature over the fields above, context `TORN-PQ/enrollment-cert/v1` |
| 3309 | Device signature, context `TORN-PQ/login/v2` |

The device signs these request fields in this order, each prefixed with its length as a big-endian `u32`: `BLAKE3(vp_cose)`, `aud`, `nonce`, `channel_binding`, `hw_epoch_token`, `epoch_t` (u64, the server's epoch if not sent), `base_action_digest` (empty if not sent), `pqc_profile` (`plonky3-blake3` if not sent), `scope` (`openid profile` if not sent). The `leaf_*` fields are optional hints: the server works out the leaf itself, and refuses the login if they differ. The first five fields are `pq_enrollment_cert_hex` from `/admin/v1/enroll`. An absent or invalid proof is answered like any refused login: `200` with a shadow token.

## Epoch Gate Token (`hw_epoch_token`)

Required with every folded proof, 136 bytes:

| Bytes | Field |
|---|---|
| 32 | `C_0` |
| 8 | Gate counter, big-endian. At least the note's epoch, at most the server's epoch plus its window |
| 32 | Checkpoint binding |
| 64 | Ed25519 signature by the gate's key |

    binding = SHA-256("TORN-EPOCH-CHECKPOINT/v1\0" || state_commit || BE32(t_max) || BE32(max_k))
    signed  = "TORN-EPOCH-HW/v4\0" || C_0 || BE64(epoch) || BE64(counter) || binding

A folded proof does not show that the epoch secret, `t_max` or `max_k` belong to `C_0`. This signature does, so the server recomputes the binding from the checkpoint and refuses any difference. The gate must therefore sign **after** the epoch step: call `advance_epoch`, sign `hw_epoch_token_message`, then `attach_hw_epoch_token`. Tokens in the former 104-byte form are refused.

The guarantee is the gate's: keep its key in hardware, apart from the note secret.

## Cluster Spend Agreement (`POST /mesh/v1/note-claim`)

Takes the same body as `/mesh/v1/nullifier-sync` and returns `{ "granted": bool }`. Grants are counted per node key, taken from the authenticated answer. A node grants a note once, durably, and only when hydrated. A login needs `cluster size / 2` (rounded down) grants from other nodes.

## Mesh Message Authentication (`X-TornNote-Mesh-Auth`)

Every mesh request and every answer carries this header: 160 bytes in hex.

| Bytes | Field |
|---|---|
| 32 | Request id, random for each request. An answer repeats it |
| 32 | Ed25519 public key of the sending node. `NodeId = BLAKE3("TORN-NODE/v6\0" \|\| key)` |
| 32 | BLAKE3 MAC under the cluster's shared key |
| 64 | Signature by the node key over `"TORN-MESH/node-signature/v2\0" \|\| MAC` |

The MAC covers `"TORN-MESH-HTTP-MAC/v2\0"`, the request id, the node key, and these parts, each preceded by its length as an 8-byte big-endian integer: for a request `"request"`, method, path, body; for an answer `"answer"`, path, status (u16), body. An answer that does not match its request id is discarded.

`POST /mesh/v1/state-merge` takes the shape of a `reconcile` answer and adds its spends, decoys and revocations to the receiver. Nothing is ever removed. Nodes send it when they revoke a device, and after `reconcile` with whatever the peer was missing.
