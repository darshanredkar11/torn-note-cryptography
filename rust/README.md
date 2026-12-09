# Torn Note Rust Chain-of-Trust & PQC Workspace (`v0.2.0`)

This 5-crate Cargo workspace implements Torn Note's decentralized Chain-of-Trust, curve-free Goldilocks STARK spend proofs, hybrid post-quantum signatures, and active-breach nullification controls as formally verified in [`lean/TornNoteFormal/`](../lean/TornNoteFormal/) and documented in [`docs/core/MATHEMATICAL_OPERABILITY_REFERENCE.md`](../docs/core/MATHEMATICAL_OPERABILITY_REFERENCE.md) and [`docs/releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md`](../docs/releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md).

## Workspace Crates (`v0.2.0`)

| Crate | Path | Responsibility |
|---|---|---|
| `torn-note-trust-log` | [`trust-log/`](trust-log/) | Witnessed append-only transparency log (`LogCRHF`, RFC 6962 / C2SP `tlog-tiles`), RFC 9942 `COSE_Sign1` receipts (`vds = 395`, `vdp = 396`), RFC 9943 delegation quotas & `VelocityPolicyConfig` circuit breakers, tripwire commitment recording, $2k > n + f$ witness co-signing (`409 Conflict`), and `SignatureSuite::HybridPq` (`Ed25519 + SLH-DSA-SHA2-FORS`). |
| `torn-note-nullifier-registry` | [`nullifier-registry/`](nullifier-registry/) | Deterministic shard routing (`u32::from_be_bytes(eta[0..4]) % num_shards`), atomic per-shard spend state (`commitCount <= 1`, idempotent retries, `409 Conflict`), `HybridPq` `SpendReceipt` signing, periodic `SpendBatchAnchor` logging, tripwire decoy batch self-destruct, and crash-safe SHA-256 `ShardWal` persistence. |
| `torn-note-zk-stark` | [`zk-stark/`](zk-stark/) | Curve-free 64-bit Goldilocks ($p = 2^{64} - 2^{32} + 1$) + 8-wide Poseidon2 arithmetic and 16-query SHA-256 Merkle-IOP FRI-STARK prover & verifier with zero elliptic curves. |
| `torn-note-oblivious-relay` | [`oblivious-relay/`](oblivious-relay/) | Zero-trust MAC-authenticated encrypted relay (`BlindRelay`) plus per-device `CanonicalTxPreview` inspection ("no blind signing") across `Master`, `HalfA`, and `HalfB`. |
| `torn-note-vc-envelope` | [`vc-envelope/`](vc-envelope/) | W3C VCDM 2.0 `COSE_Sign1` envelopes (`application/vc+cose`, `application/vp+cose`, `did:key:z6Mk...`), OpenID4VP `(nonce, aud)` binding, `RevocationView` checks, `SpendProofV2::CurveFreeStark` dispatch, `verify_and_spend_vp`, `simulate`, and `generate_and_verify_proofs`. |

## Running Tests & Tools

```bash
cd rust
cargo test --offline --workspace --all-targets

# Standalone simulation & portable STARK/COSE proof verification
cargo run --offline --release --bin simulate -- --scenario all --storm-count 512
cargo run --offline --release --bin generate_and_verify_proofs -- --v2-stark --verify-only
cargo run --offline --release --bin generate_and_verify_proofs -- --verify-only
```
