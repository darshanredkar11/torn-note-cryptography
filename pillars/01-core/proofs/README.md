# Pillar 1 Verified Proofs (`pillars/01-core/proofs`)

- [`evidence_bundle.json`](evidence_bundle.json) — Offline-verifiable `torn-note-evidence-v1.0.0` bundle (`XMSS-MT-SHA2-FORS-H16` hybrid witness policy `2*3 > 4 + 1`).
- [`stark_proof.json`](stark_proof.json) — Compact `v1.0.0` `Plonky3` KoalaBear `Poseidon2` FRI-STARK (`128`-bit conjectured over all error terms, blinded: `log_blowup = 3`, `num_queries = 44`, `pow_bits = 4`, public `note_j`, zero elliptic curves).
- [`stark_metrics.json`](stark_metrics.json) — Measured `--release` prove/verify timings for `stark_proof.json`.
- [`lean_axiom_audit.txt`](lean_axiom_audit.txt) — Lean 4 `#print axioms` audit (`lean/TornNoteFormal/`, `13` modules, `107` public theorems, `0` `sorry`, `0` custom axioms).
- [`groth16_proof.json`](groth16_proof.json), [`groth16_public.json`](groth16_public.json), [`groth16_metrics.json`](groth16_metrics.json) — Frozen historical `v0.1.0` BN254 differential baseline.
