# Torn Note Cryptography — Lean 4 Formal Validation (`v0.2.0`)

This directory contains the machine-checked Lean 4 (`v4.36.0`) formalization across **9 modules** (`0 sorry`, verified axiom audit in [`../proofs/lean_axiom_audit.txt`](../proofs/lean_axiom_audit.txt)).

## Modules

- [`TornNoteFormal/Merkle.lean`](TornNoteFormal/Merkle.lean) — Length-prefixed `encodeTuple_injective` vs. `rawConcat_not_injective`, `EMPTY_LEAF` padding (`odd_leaf_duplication_root_collision`), depth-bounded soundness (`perfectTree_verify_sound`), and quadratic selector soundness.
- [`TornNoteFormal/Authorization.lean`](TornNoteFormal/Authorization.lean) — Strict-subset compromise resistance across all 7 strict subsets (`strict_subset_insufficiency`), provenance (`no_out_of_inventory_fabrication`), action binding, V1/legacy domain separation, and key-homomorphism scaffolding.
- [`TornNoteFormal/SpendStateMachine.lean`](TornNoteFormal/SpendStateMachine.lean) — Inductive trace invariant (`reachable_store_invariant`, `commitCount k <= 1`), outbox consistency, and terminal state immutability.
- [`TornNoteFormal/ZKRelation.lean`](TornNoteFormal/ZKRelation.lean) — Classical `v0.1.0` Groth16 / BabyJubjub relation (`nullifier_uniquely_binds_note_secrets`, `circom_rejects_zero_scalar`).
- [`TornNoteFormal/ShamirGF256.lean`](TornNoteFormal/ShamirGF256.lean) — Exact `GF(2^8)` (`0x11b`) field laws (`bv_decide` LRAT proofs), Lagrange recovery, `(t - 1)`-share secrecy, and duplicate/Sybil admission (`admitAll_sound`).
- [`TornNoteFormal/TrustLog.lean`](TornNoteFormal/TrustLog.lean) — RFC 6962 / C2SP consistency soundness (`consistency_proof_sound`), `2k > n + f` witness quorum anti-equivocation (`witness_quorum_anti_equivocation`, `two_k_gt_n_insufficient_with_one_byzantine`), and preventive delegation quota invariants (`delegation_quota_invariant`).
- [`TornNoteFormal/CurveFreeZKRelation.lean`](TornNoteFormal/CurveFreeZKRelation.lean) *(`v0.2.0`)* — Curve-free Goldilocks ($p = 2^{64} - 2^{32} + 1$) + Poseidon2 symmetric key derivation, canonical limb validity, `batch_id`-scoped nullifiers (`same_note_distinct_tx_same_nullifier_pq`), and tripwire bit rejection (`curve_free_relation_rejects_tripwire`).
- [`TornNoteFormal/TripwireRevocation.lean`](TornNoteFormal/TripwireRevocation.lean) *(`v0.2.0`)* — Indistinguishable decoy leaf trapdoors (`tripwire_spend_revokes_batch`) permanently blocking all remaining leaves in a compromised batch (`revoked_batch_blocks_all_future_spends`).
- [`TornNoteFormal/VelocityPolicy.lean`](TornNoteFormal/VelocityPolicy.lean) *(`v0.2.0`)* — Sliding-window issuance caps over `TrustLog` (`velocity_bound_invariant`) plus burst counterexample (`unbounded_epoch_burst_breaks_velocity`).

## Build & Verify

```bash
cd lean
lake clean && lake build
```
