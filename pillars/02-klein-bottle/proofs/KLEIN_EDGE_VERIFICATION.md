# Klein Edge Proof & Polymorphic Mirror Verification Record (`pillars/02-klein-bottle/proofs`)

- Formal protocol proofs: [`lean/TornNoteFormal/KleinBottle.lean`](../../../lean/TornNoteFormal/KleinBottle.lean) (`shadow_is_absorbing`, `shadow_zero_registry_pollution`, `real_single_spend_conservation`, `unauthenticated_neck_preserves_revoked_c0`, `neck_revocation_termination`, `0` `sorry`, `0` custom axioms).
- Standalone `klein-edge` tests (`pillars/02-klein-bottle/src/klein-edge/tests/klein_edge_tests.rs`):
  - Verifies protocol-agnostic `LegacyJwtEvaluator`, `OAuth2OpaqueEvaluator`, `Fido2PasskeyEvaluator`, and `McpToolGuardEvaluator` behind `KleinEdgeEngine`.
  - Verifies invariant `203 B` (`271 B` b64url) wire symmetry across $\sigma = +1$ and $\sigma = -1$.
  - Verifies 4-track polymorphic mirroring (`Track 0..3`), `passive_data_only == true`, and unauthenticated `D_neck` DoS immunity.
- Live E2E server check (`scripts/e2e_blackbox_suite.py` Test 6 & Test 8): `6,000 µs` default `ConstantTimeTwistPadder` enforced (`>= 5.5 ms` observed on invalid CBOR probes) and unauthenticated `D_neck` victim `C_0` left unrevoked.
