# Entangled $\Psi_t$ Mesh: 1-RTT Sliding-Window Nullifier Convergence and Crash-Safe Replica Synchronization for Single-Use Capability Gateways

**Abstract—** Enforcing single-use semantics across geo-distributed capability verification gateways requires sub-second replay convergence without sacrificing local lock-free availability or relying on global Byzantine consensus per request. Moreover, naive bitwise XOR accumulators suffer silent state divergence under symmetric-difference collisions (`A ^ B == C ^ D`). We formalize and implement *Entangled $\Psi_t$ Mesh* (`pillars/03-mesh/src/mesh` + `products/passwordless-sidecar/src/server/src/mesh_transport.rs`), a coordinator-free 1-RTT state synchronization protocol over bounded epoch windows `[t - Δ, t + Δ]`. Each replica summarizes every active epoch via a lexicographically sorted, domain-separated BLAKE3 Merkle root (`TORN-PSI-LEAF/v1`, `TORN-PSI-NODE/v1`, `TORN-PSI-ROOT/v1`) binding active nullifiers, surgical decoys, and CRL commitments into a collision-resistant 32-byte digest $\Psi_t$. Replicas exchange $\Psi_t$ vectors over authenticated BLAKE3-MAC TCP RPCs (`/mesh/v1/reconcile`, `/mesh/v1/decoy-sync`, `/mesh/v1/nullifier-sync`), transferring **`0 B`** whenever digests match and converging mismatched partitions in **1 RTT** (`34.107 ms` for `1,000` dirty nullifiers across `192,064 B`; `52.952 ms` for cold 3-epoch replica hydration over `288,128 B`). Combined with RFC 2782 DNS SRV discovery, uniform `503` `/readyz` gating across all `/v1/*` routes until hydration completes, per-tenant non-blocking locks released prior to outbound TCP I/O, and crash-safe `(note_epoch, SpendReceipt)` `ShardWal` persistence (`TORN_WAL_DIR`), Entangled Mesh preserves strict replay protection across node crashes and restarts.

**Index Terms—** Distributed nullifier synchronization, Merkle set commitments, sliding-window state, write-ahead logging, DNS SRV service discovery.

---

## I. Introduction and Failure Modes of Naive Accumulators

Distributed single-use gateways face two coupled replication hazards:
1. **Unbounded Log Growth vs. Restart Replay Windows:** Storing every ever-spent nullifier grows memory linearly forever, yet restarting a volatile replica wipes memory and reopens already-spent credentials to replay unless on-disk write-ahead logs accurately rebuild per-epoch buckets `[t - Δ, t + Δ]` for both eviction and mesh export.
2. **XOR Cancellation Collisions:** An earlier checksum construction `psi = foldl (^) 0 etas` permits distinct nullifier pairs `{A, B}` and `{C, D}` with `A ^ B = C ^ D` to yield identical state digests, causing replicas to falsely report convergence (`0 B` synced) while holding conflicting spent sets.

*Entangled $\Psi_t$ Mesh* resolves both in a compact zero-external-consensus architecture validated end-to-end across live multi-process TCP clusters and crash-restart harnesses (`SIGKILL`).

---

## II. Protocol Design

### A. Collision-Resistant Sorted-Set $\Psi_t$ (`pillars/03-mesh/src/mesh/src/psi.rs`)
For each epoch $t \in [\text{active\_epoch} - \Delta, \text{active\_epoch} + \Delta]$:
1. Active nullifiers (`eta`) are collected from `NullifierRegistry::export_epoch_records(t)`, sorted lexicographically, and hashed into a domain-separated BLAKE3 Merkle tree (`TORN-PSI-LEAF/v1`, `TORN-PSI-NODE/v1`).
2. Active surgical decoys at epoch $t$ and CRL commitments `C_0` are likewise canonicalized into sorted Merkle roots.
3. The final digest binds `BLAKE3("TORN-PSI-ROOT/v1" || epoch_t || nullifier_merkle_root || decoy_merkle_root || crl_merkle_root)`. Sorting guarantees arrival-order invariance (`compute_psi({A, B}) == compute_psi({B, A})`) while BLAKE3 Merkle folding kills XOR cancellation (`compute_psi({A, B}) != compute_psi({C, D})` when `{A, B} != {C, D}`).

### B. Authenticated 1-RTT Reconciliation, Broadcast & RFC 2782 Discovery
- **Authenticated `/mesh/v1/*` Transport:** Every internal mesh message (`POST /mesh/v1/reconcile`, `POST /mesh/v1/decoy-sync`, `POST /mesh/v1/nullifier-sync`) carries a constant-time BLAKE3 keyed MAC (`X-TornNote-Mesh-Auth`) derived from `TORN-MESH-AUTH/v1`; unauthenticated requests fail closed with HTTP `401 Unauthorized` and `0` state writes.
- **RFC 2782 DNS SRV Discovery (`mesh_transport.rs`):** A dependency-free UDP DNS SRV (RR type `33`) client discovers Kubernetes headless service peers ordered by `(priority asc, weight desc)`, falling back cleanly to static `TORN_MESH_PEERS` or `ToSocketAddrs`.
- **Non-Blocking Outbound Replication:** Tenant mutexes are released *before* outbound `TcpStream` broadcasts (`2s` connect/read/write timeouts), preventing a stalled peer from serializing healthy local tenants or `/healthz`/`/readyz` probes.
- **Uniform Hydration Gate:** Until live 1-RTT reconciliation converges active-window $\Psi_t$ against at least one peer when mesh peers are configured, `GET /readyz` and all `/v1/*` routes (`/v1/auth/challenge`, `/v1/oauth/token`, `/v1/oauth/introspect`, `/v1/envoy/ext-authz*`) return `503 Service Unavailable`.

### C. Epoch-Bucketed Crash-Safe WAL (`TORN_WAL_DIR`)
`WalEntry::Commit { note_epoch, receipt }` persists each spend's exact `note_epoch` to checksummed disk logs. During `NullifierShard::open_with_wal`, entries repopulate both `records` AND `epoch_buckets`, preserving exact pre-crash $\Psi_t$, post-restart `advance_epoch` eviction, and blocking pre-crash replays even after `SIGKILL` recovery with zero online peers.

---

## III. Evaluation (`--release` & Multi-Process E2E)

| Benchmark / Test | Workload | Measured Result |
|---|---|---|
| **Identical $\Psi_t$ Fast Check (`mesh_bench`)** | `500` epoch parity checks | **`0 B` wire transfer**, avg **`1,121.67 us`** (`1.122 ms`) |
| **1-RTT Differential Sync (`mesh_bench`)** | `1,000` dirty nullifiers (`Node A -> Node B`) | Converged in **`34.107 ms`**, `192,064 B` wire transfer |
| **Cold 1-RTT `/readyz` Hydration (`mesh_bench`)** | `3` active epochs `[t-1, t, t+1]` | Converged in **`52.952 ms`**, `288,128 B` (`503 -> 200 OK`) |
| **Shadow Absorption (`mesh_bench`)** | `5,000` requests on `torn-note-server` | **`70,918 req/s`** (`70.504 ms` total), `944 B` `/metrics` |
| **Live 2-Process Cluster & `SIGKILL` WAL (`e2e_blackbox_suite.py`)** | Node A + Node B separate OS processes (`18081`/`18082`) | Pre-hydration `503 -> 200 OK` in `420.08 ms`; live TCP nullifier/decoy broadcast `91.02 ms`; cold `SIGKILL` WAL reboot blocked replay in `125.21 ms` |

Formal proofs in `lean/TornNoteFormal/EntangledMesh.lean` (`0` `sorry`) verify set-order invariance of $\Psi_t$, XOR cancellation collision resistance, tenant isolation, and uniform `/v1/*` readiness gating when `meshReady = false`.
