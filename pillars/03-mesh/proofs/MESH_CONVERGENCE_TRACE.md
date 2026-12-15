# Entangled Mesh Proof & Live Convergence Record (`pillars/03-mesh/proofs`)

- Formal protocol proofs: [`lean/TornNoteFormal/EntangledMesh.lean`](../../../lean/TornNoteFormal/EntangledMesh.lean) (`psi_order_independent_convergence`, `psi_no_xor_cancellation_collision`, `hydration_guarantees_no_stale_spend`, `tenant_isolation_noninterference`, `rogue_join_never_mutates_mesh_state`, `0` `sorry`, `0` custom axioms).
- Multi-process TCP verification (`scripts/e2e_blackbox_suite.py` Test 2 & Test 5):
  - Two OS processes (`Node A` on `127.0.0.1:18081`, `Node B` on `127.0.0.1:18082`) booted with `TORN_MESH_PEERS`.
  - `Node B` returned `503 Service Unavailable` on `/readyz` and `/v1/auth/challenge` prior to peer hydration, then converged and flipped to `200 OK` after live `/mesh/v1/reconcile` hydration.
  - Spent nullifiers (`POST /mesh/v1/nullifier-sync`) and surgical decoys (`POST /mesh/v1/decoy-sync`) replicated live across processes in real time.
- Rust regression gates (`products/passwordless-sidecar/src/server/tests/adversarial_mesh_gates.rs`): `16/16` tests including RFC 2782 DNS SRV UDP wire parsing (`gap_015_dns_srv_wire_parser_discovers_headless_peers`) and XOR cancellation immunity (`gap_020_psi_rejects_xor_cancellation_collision`).
