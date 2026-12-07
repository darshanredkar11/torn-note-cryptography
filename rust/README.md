# Torn Note Rust Chain-of-Trust Workspace

This Cargo workspace implements the Phase 2 decentralized Chain-of-Trust infrastructure specified in [`docs/RESEARCH_WHITEPAPER.md`](../docs/RESEARCH_WHITEPAPER.md) and formally checked in [`lean/TornNoteFormal/TrustLog.lean`](../lean/TornNoteFormal/TrustLog.lean) and [`lean/TornNoteFormal/SpendStateMachine.lean`](../lean/TornNoteFormal/SpendStateMachine.lean).

## Workspace Crates

| Crate | Path | Responsibility |
|---|---|---|
| `torn-note-trust-log` | [`trust-log/`](trust-log/) | Witnessed append-only transparency log using `LogCRHF` (`0x00` leaf / `0x01` internal node), RFC 6962 inclusion & consistency proofs, C2SP `tlog-tiles`, RFC 9942 `COSE_Sign1` receipts (`vds = 395`, `vdp = 396`), RFC 9943 preventive delegation quota/revocation policy, and $2k > n + f$ Byzantine witness co-signing (`409 Conflict` on equivocation). |
| `torn-note-nullifier-registry` | [`nullifier-registry/`](nullifier-registry/) | Deterministic nullifier shard routing (`shard_id = u32::from_be_bytes(eta[0..4]) % num_shards`), atomic per-shard spend state machine (`commitCount <= 1`, idempotent identical retries, `409 Conflict` on double-spend), Ed25519 `SpendReceipt` responses, and periodic `SpendBatchAnchor` anchoring back into `TrustLog`. |
| `torn-note-vc-envelope` | [`vc-envelope/`](vc-envelope/) | W3C VCDM 2.0 `COSE_Sign1` envelopes (`application/vc+cose` & `application/vp+cose`) for `DelegationVc`, `BatchManifestVc`, and OpenID4VP-bound `AuthorizationVp`, plus the `verify_and_spend_vp` verifier pipeline. |

## How VCDM 2.0 COSE Envelopes Connect to the Lean-Verified Core

1. **Tier 0 → Tier 1 (`DelegationVc`):** Root-signed `TornNoteDelegationCredential` binds `delegate_pk`, `max_note_count`, `max_batches`, `scope`, and `revocation_epoch` with an RFC 9942 `TransparencyLogReceipt` in `evidence`.
2. **Tier 1 → Tier 2 (`BatchManifestVc`):** Delegate-signed `TornNoteBatchManifestCredential` chains from `DelegationVc.credentialSubject.delegate_pk` (`BatchManifestVc.issuer`), commits `merkle_root`, `note_count`, and sequential `batch_seq`, and proves log admission via its RFC 9942 `TransparencyLogReceipt`.
3. **Revocation & Quorum Safety:** `verify_and_spend_vp` enforces $2k > n + f$ witness quorum intersections (`TrustLog.lean`), checkpoint freshness, verifier `min_revocation_epoch`, and any committed `RevocationEvent` targeting `cert_id`, `delegate_id`, or `batch_id`.
4. **Tier 3 Torn Note Core → Atomic Spend:** After checking OpenID4VP `(nonce, aud)` binding and both logged VCs, `verify_and_spend_vp` verifies the Track 1 Torn Note Merkle path (`0x00 || encodeTuple(...)` leaves, `0x01 || left || right` nodes, strict index/depth bounds matching `Merkle.lean` and `vectors/v1_golden.json`) against `BatchManifestVc.credentialSubject.merkle_root`, then commits $\eta$ atomically in `NullifierRegistry` (`commitCount <= 1`, matching `SpendStateMachine.lean`).

## Running Tests

```bash
cd rust
cargo test --workspace --all-targets
```

Run the standalone `TrustLog` demo binary (set `TRUST_LOG_LISTEN=127.0.0.1:8080` to serve HTTP endpoints):

```bash
cd rust
cargo run --bin trust_log_demo
```
