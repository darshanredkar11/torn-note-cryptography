# Entangled State-Vector Mesh & `torn-note-server` Proxy (`v0.6.0`)

**Status:** Verified & Frozen Baseline (`v0.6.0`)  
**Workspace Crates:** [`rust/mesh/`](../rust/mesh/) (`torn-note-mesh`) · [`rust/server/`](../rust/server/) (`torn-note-server`)  
**Formal Verification (Gate M5):** [`lean/TornNoteFormal/EntangledMesh.lean`](../lean/TornNoteFormal/EntangledMesh.lean) (`5` theorems, `0` `sorry`, `0` custom axioms)  
**Adversarial & Benchmark Runners:** `adversarial_mesh_gates.rs` (Gates M1–M4) & `examples/mesh_bench.rs` (`SEED=0x544F524E_00000006`)

---

## 1. Overview

In `v0.5.0`, individual verification nodes enforced Klein Bottle state transitions ($\sigma \in \{+1, -1\}$) and $O(\text{active window})$ surgical leaf decoys. In production multi-replica deployments, however, nodes scale horizontally across regions without a single-point-of-failure coordinator.

`v0.6.0` introduces:
1. **`torn-note-mesh` (`rust/mesh/`):** A mathematically discoverable, coordinator-free coordination layer using deterministic XOR-metric routing, Klein-gated peer admission, order-independent 32-byte Entangled State Vectors ($\Psi_t$), 1-RTT symmetric-difference reconciliation, and strict `/readyz` hydration gating.
2. **`torn-note-server` (`rust/server/`):** A single deployable multi-tenant HTTP proxy binary combining `torn-note-adapter`, `KleinBottleStateMachine`, `torn-note-mesh`, zero-downtime overlapping `KeyRing` rotation, Prometheus `/metrics`, SRE surgical decoy injection (`POST /admin/v1/decoy-leaf`), and structured JSON `TrustLog` SIEM streaming (`/admin/v1/siem`).

```mermaid
flowchart LR
    PeerJoin["Joining Node\n(Single-Pass Admission Note)"] -->|"Verify via KleinBottle\n(aud=torn-note-mesh/join)"| Check{+1 or -1?}
    Check -->|"sigma = -1 (Rogue)"| Trap["Indistinguishable Envelope\n0 Real Peers Leaked\n0 Registry Mutation"]
    Check -->|"sigma = +1 (Valid)"| Table["XorRoutingTable\nNodeId = BLAKE3('TORN-NODE/v6\\0' || pk)"]
    Table -->|"Psi_a == Psi_b"| Zero["0 Bytes Transferred\nReady"]
    Table -->|"Psi_a != Psi_b"| Sync["1-RTT Symmetric-Difference Sync\n[t_now - delta, t_now + delta]"]
    Sync --> Ready["/readyz: 503 -> 200 OK"]
```

---

## 2. Entangled State-Vector Mesh (`torn-note-mesh`)

### 2.1 Deterministic XOR-Metric Discovery & Klein-Gated Admission
Every node derives its 32-byte identity deterministically without a central registry:

$$\text{NodeId} = \text{BLAKE3}(\text{"TORN-NODE/v6\textbackslash0"} \parallel \text{pk}_{\text{node}})$$

Distances between peers use the big-endian XOR metric $d(a, b) = a \oplus b$ (`xor_distance`), inducing a canonical ascending ordering in `XorRoutingTable`.

Peer join requests carry a single-pass `AuthorizationVp` routed through `KleinBottleStateMachine::transition(...)`:
- **Valid admission ($\sigma = +1$):** Inserts `PeerDescriptor` into `XorRoutingTable` and discloses current peers.
- **Forged/replayed/rogue admission ($\sigma = -1$):** Returns a wire-indistinguishable `OpaqueSessionToken` + `NextChallengeEnvelope` with `discovered_peers = []`, **zero** peer topology leaked, and **zero** writes to `XorRoutingTable` or `admission_registry`.

### 2.2 Collision-Resistant 32-Byte State Vector ($\Psi_t$)
For each bounded active epoch $t \in [t_{\text{now}} - \Delta, t_{\text{now}} + \Delta]$, every node computes a collision-resistant **canonical sorted domain-separated Merkle commitment** (`GAP-020`, replacing legacy XOR):

$$\Psi_t = \text{BLAKE3}\!\left(\text{"TORN-PSI-ROOT/v1"} \parallel \text{be64}(t) \parallel \text{MerkleRoot}(\text{sort}(N_t)) \parallel \text{MerkleRoot}(\text{sort}(D_t)) \parallel \text{crl\_root}\right)$$

Because canonical lexicographical sorting + Merkle hashing (`TORN-PSI-LEAF/v1`, `TORN-PSI-NODE/v1`) is permutation-invariant AND immune to XOR cancellation collisions (`psi_no_xor_cancellation_collision`), any cluster nodes observing the same active nullifiers $N_t$, surgical decoys $D_t$, and sorted CRL root converge bit-for-bit to the exact same $\Psi_t$ regardless of arrival order:
- **Identical state ($\Psi_a == \Psi_b$):** Sync short-circuits with **`0` bytes transferred**.
- **Divergent state ($\Psi_a \neq \Psi_b$):** `POST /mesh/v1/reconcile` (authenticated via `X-TornNote-Mesh-Auth`) exchanges missing `(note_epoch, SpendReceipt)` & `SurgicalDecoy` deltas over live TCP/HTTP in **1 RTT**, verifying `SpendReceipt::verify()` on every imported nullifier delta before updating local buckets.

### 2.3 Readiness Hydration Gate (`/readyz`) & Peer Discovery
A newly booted replica configured with `TORN_MESH_PEERS` or `TORN_MESH_HEADLESS_SRV` (RFC 2782 DNS SRV Type `33` discovery) initializes with `is_ready() == false` (`GET /readyz` AND all `/v1/*` traffic endpoints return **HTTP `503 Service Unavailable`** uniformly without tenant enumeration). Once live TCP 1-RTT hydration reconciles all epochs in `[active_epoch - delta, active_epoch + delta]` and verifies $\Psi_t^{\text{local}} == \Psi_t^{\text{peer}}$, lock-free readiness flips atomically to **`200 OK`**.

---

## 3. Deployable Multi-Tenant Proxy (`torn-note-server`)

### 3.1 Production HTTP Endpoints & Runtime Hardening (`v1.0.0`)

`torn-note-server` uses per-tenant locking (`RwLock<BTreeMap<TenantId, Arc<Mutex<TenantContext>>>>`), `AtomicUsize` concurrency bounding (`TORN_MAX_CONCURRENT_REQUESTS=256`), Slowloris `5s` timeouts, `4096 B`/`64`/`16384 B` header caps (`431`), HTTP smuggling rejection (`400`), fail-closed secret loading (`TORN_SECRETS_DIR` / `--dev-ephemeral`), default `6,000 µs` `ConstantTimeTwistPadder`, and crash-safe `TORN_WAL_DIR` `note_epoch` persistence.

| Method & Path | Auth / Scope | Behavior |
|---|---|---|
| `GET /healthz` | Public (Liveness, lock-free) | Returns `200 OK` JSON (`status: "ok"`, `node_id_hex`, `version: "1.0.0"`) |
| `GET /readyz` | Public (Readiness, lock-free) | `503 Service Unavailable` until live 1-RTT $\Psi_t$ hydration finishes; then `200 OK` |
| `GET /metrics` | Bearer `TORN_METRICS_TOKEN` / `TORN_ADMIN_TOKEN` | `401` if unauthenticated; escaped Prometheus `0.0.4` metrics |
| `POST /v1/auth/challenge` | `X-Tenant-Id` | Issues stateless `K_trap`-authenticated nonce `tn4_...` (`300s` TTL; `503` if `!mesh_ready`) |
| `POST /v1/oauth/token` | `X-Tenant-Id` | RFC 8693 COSE VP exchange (`200 OK` across `+1`/`-1`; broadcasts nullifiers to peers) |
| `POST /v1/oauth/introspect` | `X-Tenant-Id` + RP Secret | RFC 7662 check with overlapping `KeyRing` + cross-replica `203 B` token unsealing (`300s` TTL) |
| `GET / POST /v1/envoy/ext-authz` | Envoy Proxy Sidecar | Fail-closed AuthZ (`200 OK` strictly on `active: true`; `401` otherwise) |
| `GET /.well-known/jwks.json` | `X-Tenant-Id` | RFC 7517 legacy `OKP` (`Ed25519`) keys including overlapping rotated `kid`s |
| `GET /.well-known/jwks-pqc.json` | `X-Tenant-Id` | RFC 9964 isolated `AKP` (`ML-DSA-65`, `ML-DSA-44`) keys when genuine FIPS 204 keys are configured |
| `POST /admin/v1/decoy-leaf` | Bearer `TORN_ADMIN_TOKEN` | Surgically decoys `LeafAddress`, emits SIEM event, broadcasts live to peers |
| `GET /admin/v1/siem` | Bearer `TORN_ADMIN_TOKEN` | Structured JSON array of `klein_trap_neck` and `surgical_decoy` events |
| `POST /mesh/v1/*` | `X-TornNote-Mesh-Auth` | Authenticated peer endpoints (`/reconcile`, `/decoy-sync`, `/nullifier-sync`; `401` otherwise) |

### 3.2 Prometheus Metrics & SIEM Streaming
Every tenant exports isolated metrics:
- `klein_transitions_total{orientation="real|shadow",tenant="..."}`
- `surgical_decoys_active{tenant="..."}`
- `mesh_psi_synced{tenant="..."}`
- `mesh_hydration_ms{tenant="..."}`
- `epoch_evictions_total{tenant="..."}`

Every `D_neck` (`depth >= 4`) self-intersection append to `TrustLog` and every `POST /admin/v1/decoy-leaf` mutation emits a structured `SiemEvent` containing `seq`, `ts_ms`, `tenant_id`, `event_type`, `leaf_index`, `psi_t_hex`, and `summary`.

---

## 4. Verification & `--release` Benchmark Summary (`SEED=0x544F524E_00000006`)

### Rust Gates M1–M4 (`torn-note-server` + `torn-note-mesh`)
- **Gate M1:** 5-node XOR mesh converged on `100` staggered spends + `10` decoys across opposite arrival orders (`Psi_a == Psi_b` verified **`0 B`** transfer); rogue join trapped to `ShadowMinusOne` with `discovered_peers = []` and `0` routing/registry writes.
- **Gate M2:** Unhydrated replica returned **`503`** on `/readyz` and blocked spends until 1-RTT hydration flipped `/readyz` to **`200`** and caught peer-spent nullifier replay (`DoubleSpendConflict` / `ShadowMinusOne`).
- **Gate M3:** `rotate_k_trap("kid-v2", ...)` kept pre-rotation `"kid-v1"` sessions `active: true`; decoy injection + bot storm in `"acme"` left `"globex"` with `0` decoys and `0` shadow transitions; unauthorized admin decoy returned `401`.
- **Gate M4:** Multi-threaded `TcpListener` proxy verified live HTTP `/healthz`, `/readyz`, and `/metrics`.

### Measured `--release` Numbers (`mesh_bench`)
```text
mesh_sync_identical_psi     | transfers=0 B      | avg_latency=291.13 us
mesh_sync_1000_delta_1rtt   | converged=true     | wire_bytes=192064 B | latency=33.901 ms
cold_replica_1rtt_hydration | epochs=3           | wire_bytes=288128 B | latency=50.899 ms
server_klein_shadow_absorb  | requests=5000      | throughput=83204 req/s | total_time=60.093 ms
```

### Lean 4 Formal Proof Gate M5 ([`EntangledMesh.lean`](../lean/TornNoteFormal/EntangledMesh.lean))
- `psi_order_independent_convergence`: `[propext, Quot.sound]`
- `hydration_guarantees_no_stale_spend`: `[propext]`
- `tenant_isolation_noninterference`: `[propext, Classical.choice, Quot.sound]`
- `rogue_join_never_mutates_mesh_state`: `[propext]`
