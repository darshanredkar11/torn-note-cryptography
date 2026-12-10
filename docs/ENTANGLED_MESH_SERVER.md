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

### 2.2 Order-Independent 32-Byte State Vector ($\Psi_t$)
For each bounded active epoch $t \in [t_{\text{now}} - \Delta, t_{\text{now}} + \Delta]$, every node computes:

$$\Psi_t = \text{BLAKE3}\!\left(\text{"TORN-PSI/v6\textbackslash0"} \parallel \text{be64}(t) \parallel \bigoplus_{\eta \in N_t} \eta \parallel \bigoplus_{a \in D_t} a \parallel \text{crl\_root}\right)$$

Because set deduplication + bitwise XOR ($\oplus$) is associative, commutative, and invariant under insertion permutation (`psi_order_independent_convergence`), any cluster nodes observing the same active nullifiers $N_t$, surgical decoys $D_t$, and sorted CRL root converge bit-for-bit to the exact same $\Psi_t$ regardless of arrival order or network partition history:
- **Identical state ($\Psi_a == \Psi_b$):** Sync short-circuits with **`0` bytes transferred**.
- **Divergent state ($\Psi_a \neq \Psi_b$):** `reconcile_epoch` exchanges the bounded symmetric difference in **1 RTT**, verifying `SpendReceipt::verify()` on every imported nullifier delta before updating local buckets.

### 2.3 Readiness Hydration Gate (`/readyz`)
A newly booted replica initializes with `is_ready() == false` (`GET /readyz` returns **HTTP `503 Service Unavailable`** and `MeshNode::record_spend_if_ready` returns `Err(MeshError::NodeNotReady)`). Once `hydrate_from_peer` reconciles all epochs in `[active_epoch - delta, active_epoch + delta]` and verifies $\Psi_t^{\text{local}} == \Psi_t^{\text{peer}}$, readiness flips atomically to **`200 OK`**.

---

## 3. Deployable Multi-Tenant Proxy (`torn-note-server`)

### 3.1 Production HTTP Endpoints

| Method & Path | Auth / Scope | Behavior |
|---|---|---|
| `GET /healthz` | Public (Liveness) | Returns `200 OK` JSON (`status: "ok"`, `node_id_hex`, `version`) |
| `GET /readyz` | Public (Readiness) | `503 Service Unavailable` until 1-RTT $\Psi_t$ hydration finishes; then `200 OK` |
| `GET /metrics` | Prometheus Scrape | Text exposition `0.0.4` per-tenant gauges & counters |
| `POST /v1/auth/challenge` | `X-Tenant-Id` | Issues channel-bound single-use nonce `tn4_...` |
| `POST /v1/oauth/token` | `X-Tenant-Id` | RFC 8693 COSE VP exchange (`200 OK` across `+1`/`-1`) |
| `POST /v1/oauth/introspect` | `X-Tenant-Id` + RP Secret | RFC 7662 check with overlapping `KeyRing` fallback (`+1` `active: true`, `-1` labyrinth) |
| `GET /.well-known/jwks.json` | `X-Tenant-Id` | RFC 7517 legacy `OKP` (`Ed25519`) keys including overlapping rotated `kid`s |
| `GET /.well-known/jwks-pqc.json` | `X-Tenant-Id` | RFC 9964 isolated `AKP` (`ML-DSA-65`, `ML-DSA-44`) keys |
| `POST /admin/v1/decoy-leaf` | Bearer `TORN_ADMIN_TOKEN` | Surgically decoys `LeafAddress`, emits SIEM event, syncs peers in 1 RTT |
| `GET /admin/v1/siem` | Bearer `TORN_ADMIN_TOKEN` | Structured JSON array of `klein_trap_neck` and `surgical_decoy` events |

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
