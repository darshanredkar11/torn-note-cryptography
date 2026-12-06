# Torn Note Cryptography — Lean 4 Formal Validation

This directory contains a machine-checked Lean 4 (`v4.36.0`) formalization of the mathematical models across `torn-note-cryptography`.

## Modules

- [`TornNoteFormal/Merkle.lean`](TornNoteFormal/Merkle.lean)
  - Length-prefixed tuple encoding (`encodeTuple_injective`) vs. raw concatenation (`rawConcat_not_injective`)
  - Odd-leaf duplication root ambiguity (`odd_leaf_duplication_root_collision`: `merkleRoot [a, b, c] = merkleRoot [a, b, c, c]`)
  - Depth-bounded perfect Merkle tree soundness under collision resistance (`perfectTree_verify_sound`)
  - Circom `PrivateMerkleMembership` quadratic selector soundness (`boolean_constraint_iff`, `selector_sound`, `selector_malleable_without_boolean_constraint`)
- [`TornNoteFormal/Authorization.lean`](TornNoteFormal/Authorization.lean)
  - Completeness (`verifyCore_complete`)
  - Strict-subset compromise resistance across all 7 strict subsets of `{master, A, B}` under EUF-CMA (`strict_subset_insufficiency`)
  - Per-manifest inventory provenance / anti-fabrication under EUF-CMA + CRHF (`no_out_of_inventory_fabrication`)
  - Exact action binding (`exact_action_binding_legacy`)
  - V1 legacy vs. bound profile domain separation (`legacy_and_bound_domain_separated`) and anti-note-splicing (`v1_prevents_note_splicing`)
  - Additive key-homomorphism scaffolding (`scaffolding_key_homomorphism`: `s = x + zA + zB` implies `sG = X + ZA + ZB`)
- [`TornNoteFormal/SpendStateMachine.lean`](TornNoteFormal/SpendStateMachine.lean)
  - Inductive trace invariants for `BoundAuthorizationStore` (`reachable_store_invariant`, `terminal_state_immutable`): at-most-once note consumption (`commitCount k ≤ 1`), outbox consistency, and terminal state immutability
- [`TornNoteFormal/ZKRelation.lean`](TornNoteFormal/ZKRelation.lean)
  - Nullifier transaction-independence and anti-double-spend across distinct transactions (`nullifier_independent_of_transaction`, `same_note_distinct_tx_same_nullifier`)
  - Nullifier secret-binding under collision resistance (`nullifier_uniquely_binds_note_secrets`)
  - BabyJubjub scalar alias elimination (`no_scalar_alias_below_suborder`) and zero-scalar boundary comparison (`circom_allows_zero_scalar` vs. `strict_rejects_zero_scalar`)
- [`TornNoteFormal/ShamirGF256.lean`](TornNoteFormal/ShamirGF256.lean)
  - Exact `GF(2^8)` (`0x11b`) field laws matching `node/shamir.js` (`gfMul_comm`, `gfMul_assoc`, `gfMul_inv_cancel`, `ShamirField UInt8`)
  - Exact 2-of-n Shamir Lagrange reconstruction over any `ShamirField` (`shamir_two_share_reconstruct`)
  - Information-theoretic `(t - 1)`-share secrecy for `t = 2` and `t = 3` (`shamir_single_share_perfect_secrecy`, `shamir_two_of_three_perfect_secrecy`)
  - `boundDecrypt` duplicate/Sybil presentation rejection invariant (`admitAll_sound`)
- [`TornNoteFormal/TrustLog.lean`](TornNoteFormal/TrustLog.lean)
  - RFC 6962 / RFC 9942 / C2SP append-only `tlogRoot` consistency proof soundness (`consistency_proof_sound`)
  - Byzantine witness quorum anti-equivocation (`witness_quorum_anti_equivocation` requiring `2k > n + f`, plus `two_k_gt_n_insufficient_with_one_byzantine` counterexample showing `2k > n` fails for `n=3, k=2, f=1`)
  - 4-tier delegation quota & revocation invariant under registration policy admission (`delegation_quota_invariant`, plus `unpoliced_log_allows_over_issuance`)

## Build & Verify

```bash
cd lean
lake build
```

All proofs compile with zero `sorry` placeholders. Theorems in `Merkle`, `Authorization`, `SpendStateMachine`, `ZKRelation`, and the generic Shamir/admission theorems in `ShamirGF256` use only Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`); the concrete `BitVec 8` `GF(256)` bit-blasting lemmas in `ShamirGF256` use Lean's built-in `bv_decide` SAT/LRAT verifier (`_native.bv_decide.ax_*`).
