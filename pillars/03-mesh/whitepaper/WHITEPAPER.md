# Entangled $\Psi_t$ Mesh Whitepaper (`v1.0.0`): 1-RTT Sliding-Window Nullifier Convergence & Crash Recovery

## Executive Summary
Geo-distributed authentication and capability gateways must propagate consumed nullifiers and surgical decoys rapidly without risking tenant lock stalls, split-brain replay after process crashes, or silent XOR-accumulator collisions.

**Entangled $\Psi_t$ Mesh** (`pillars/03-mesh`) synchronizes sliding-window epoch state (`[t - Δ, t + Δ]`) across sibling proxies in **1 RTT** with deterministic crash recovery:

1. **Collision-Resistant Sorted Merkle $\Psi_t$ (`psi.rs`):** Replaces XOR folding with lexicographically sorted BLAKE3 Merkle commitments (`TORN-PSI-LEAF/v1`, `TORN-PSI-NODE/v1`, `TORN-PSI-ROOT/v1`) across active nullifiers, surgical decoys, and CRL roots—order-invariant yet immune to `A ^ B == C ^ D` cancellation.
2. **Authenticated 1-RTT Replication (`mesh_transport.rs`):** Exchanges only missing `(note_epoch, SpendReceipt)` records and active decoys over BLAKE3-MAC authenticated `/mesh/v1/*` endpoints (`401 Unauthorized` on unauthenticated calls). Discovers peers via static `TORN_MESH_PEERS` or dependency-free UDP **RFC 2782 DNS SRV** queries (`TORN_MESH_HEADLESS_SRV`).
3. **Lock-Free I/O & Uniform Hydration Gating:** Releases per-tenant mutexes prior to bounded (`2s` timeout) outbound TCP broadcasts, and gates `/readyz` plus all `/v1/*` routes at HTTP `503` until live 1-RTT convergence succeeds (`52.952 ms` for 3 epochs).
4. **Epoch-Bucketed `ShardWal` Recovery (`TORN_WAL_DIR`):** Persists `note_epoch` alongside every `SpendReceipt`, repopulating `epoch_buckets` after `SIGKILL` restarts so post-crash $\Psi_t$, epoch eviction, and offline replay rejection remain exact (`125.207 ms` cold reboot + block verified black-box).

## Verified Release Numbers (`mesh_bench` + `e2e_blackbox_suite.py`)
- **Identical $\Psi_t$ check:** `0 B` transferred, `1,121.67 µs` (`1.122 ms`) avg.
- **1-RTT Sync (`1,000` dirty nullifiers):** `34.107 ms`, `192,064 B` wire transfer.
- **Cold 3-epoch Hydration:** `52.952 ms`, `288,128 B` (`503 -> 200 OK`).
- **Two-node Live TCP Cluster:** `49,320+ req/s` shadow ceiling on `klein_bench` / `70,918 req/s` on `mesh_bench`; live decoy & nullifier broadcast converged cleanly in black-box multi-process tests.
