# 1-RTT Sliding-Window $\Psi_t$ Convergence and Coordinator-Free Cluster Sync

**Pillar 3 (`pillars/03-mesh`) · Version `1.0.0`**

Stateful replay and surgical decoy enforcement require fast multi-replica consistency without introducing a single-point-of-failure Raft/Paxos bottleneck or unbounded history replication. **Torn Note Mesh** hashes each active sliding-window epoch `[t_now - Δ, t_now + Δ]` into a permutation-invariant, collision-resistant 32-byte canonical sorted Merkle root $\Psi_t$. Replicas with identical active state short-circuit sync at `0` transferred bytes, while divergent replicas exchange missing `(note_epoch, SpendReceipt)` and `SurgicalDecoy` entries in 1 RTT over authenticated TCP (`/mesh/v1/*`), discovered statically via `TORN_MESH_PEERS` or dynamically via RFC 2782 DNS SRV (`TORN_MESH_HEADLESS_SRV`).
