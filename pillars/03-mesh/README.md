# Pillar 3: Entangled Sliding-Window Mesh (`pillars/03-mesh`)

Coordinator-free multi-replica state synchronization (`torn-note-mesh`):
1. **Sliding-Window Canonical Set Commitment ($\Psi_t$):** Replaces legacy XOR with sorted, domain-separated BLAKE3 Merkle commitments (`TORN-PSI-LEAF/v1`, `TORN-PSI-NODE/v1`, `TORN-PSI-ROOT/v1`), immune to XOR cancellation collisions (`EntangledMesh.lean`).
2. **1-RTT Hydration Gate (`/readyz`) & RFC 2782 DNS SRV Discovery:** New nodes block `/readyz` and all `/v1/*` routes (`503 Service Unavailable`) until live TCP `/mesh/v1/reconcile` converges `[active_epoch - delta, active_epoch + delta]`.
3. **Authenticated Peer Sync (`/mesh/v1/*`):** Constant-time `X-TornNote-Mesh-Auth` keyed BLAKE3 MACs guard all `/reconcile`, `/decoy-sync`, and `/nullifier-sync` RPCs.

## Directory Layout

- [`src/mesh/`](src/mesh/) — `torn-note-mesh` crate (`psi.rs`, `discovery.rs`, `admission.rs`)
- [`docs/`](docs/) — [`ENTANGLED_MESH_SERVER.md`](docs/ENTANGLED_MESH_SERVER.md)
- [`whitepaper/WHITEPAPER.md`](whitepaper/WHITEPAPER.md) & [`ieee-paper/IEEE_PAPER.md`](ieee-paper/IEEE_PAPER.md)
- [`proofs/`](proofs/) — `EntangledMesh.lean` & multi-node live convergence record
