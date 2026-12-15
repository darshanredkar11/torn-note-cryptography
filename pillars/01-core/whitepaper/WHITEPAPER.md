# Torn Note Core Whitepaper (`v1.0.0`): Bounded-Window, Single-Use, Four-Anchor Action Capabilities

## Executive Summary
Authorization systems built on reusable JWTs or session identifiers share a structural weakness: a credential captured anywhere along its execution path—via memory disclosure, reverse-proxy compromise, or prompt-injected tool loops—remains valid until its TTL expires or a globally replicated revocation list propagates.

**Torn Note Core** (`pillars/01-core`) replaces reusable bearer credentials with **single-use, finite-inventory capabilities** bound cryptographically to four anchors (`aud`, `nonce`, `cb`, `tx_digest`) and verified against **bounded, self-evicting sliding-window state (`[t - Δ, t + Δ]`)**.

---

## 1. Architecture & Protocol Guarantees

### 1.1 Four-Anchor Context Binding
Every capability spend derives its nullifier `eta` and transaction commitment `tx_digest` jointly over:
1. **`aud`**: Relying party, resource server, or MCP tool endpoint URI (`aud_context_digest`).
2. **`nonce`**: Fresh server-issued single-use challenge (`nonce_context_digest`).
3. **`cb`**: 32-byte mTLS channel binding or W3C WebAuthn assertion digest (`authData || clientDataHash` via `derive_fido2_channel_binding`).
4. **`tx_digest`**: Canonical action digest committing to `(tool/route, canonical_params, session/step)`.

### 1.2 Bounded Self-Evicting Sliding-Window State (`[t - Δ, t + Δ]`)
Rather than accumulating unbounded historical CRLs:
- Consumed nullifiers are sharded into `NullifierShard`s partitioned by `(note_epoch, eta)` and backed by SHA-256-checksummed `ShardWal`.
- `SurgicalDecoyTable` indexes compromised leaves strictly inside `[active_epoch - Δ, active_epoch + Δ]`.
- On epoch advancement (`advance_epoch`), buckets strictly older than `active_epoch - Δ` are dropped atomically, capping memory strictly at $O(\text{active window})$ (`64,128 B` heap after `1,000,000` decoy operations across `1,000` epoch rotations).

### 1.3 Dual Proof Profiles Under One Root (`C_0`)
| Capability Profile | Crate / Module | Use Case | Proving Latency | Verify Latency | Per-Spend Wire Size |
|---|---|---|---|---|---|
| **Hash-Native Default (`k=16`)** | `vc-envelope/hash_native.rs` | Agent MCP tool calls, internal microservice hops | **`54.61 µs`** | **`165.84 µs`** | **`535 B` COSE (`424 B` CBOR)** |
| **Hash-Native Default (`k=1,024`)** | `vc-envelope/hash_native.rs` | High-capacity session inventories | **`35.25 µs`** | **`105.54 µs`** | **`727 B` COSE (`795 B` CBOR)** |
| **`Plonky3` Folded STARK (`BLAKE3`)** | `zk-stark` + `vc-envelope` | Unlinkable external user/wallet presentations | `0.850 ms` fold / `0.906 ms` spend | **`2.276 ms`** | `218,646 B` COSE (`~433 KB` full VP) |

### 1.4 Complementary Layer for IETF Transaction Tokens
IETF Transaction Tokens (`draft-ietf-oauth-transaction-tokens`) propagate immutable caller intent across call chains, but remain replayable within their expiration window. Torn Note Core supplies the missing **single-spend enforcement layer** so a captured transaction token cannot authorize duplicate side effects.

### 1.5 Post-Quantum Trust Log & Split-Custody Assurance
- **Byzantine Witness Quorum:** `TrustLog` requires $2k > n + f$ signatures across `XMSS-MT-SHA2-FORS-H16` multi-tree hash keys (`65,536` single-use leaf trees) with strict key uniqueness (`WitnessPolicy::validate`) and `60,000 ms` max future skew bounds.
- **Zero-Exposure Ratchet:** `enroll_device_with_hw_gate` zeroizes $S_0$ permanently; forward-secret ratchets $S_t \to S_{t+1}$ pair `EpochStepAir` with `C_0`-bound `HardwareCounterEpochGate` attestations.
- **Surgical Sibling Isolation:** Compromised leaves (`L_3`) twist cleanly to rejection via server-derived `LeafAddress::derive(aud, route_scope, epoch_t, note_j)` while `9/9` healthy sibling leaves continue uninterrupted.

---

## 2. Reproducible Verification
- Core crates test suites: `cd rust && cargo test --offline --locked -p torn-note-vc-envelope -p torn-note-zk-stark -p torn-note-nullifier-registry -p torn-note-trust-log -p torn-note-oblivious-relay --all-targets`
- Release benchmarks: `hash_native_bench`, `audit_bench`, `surgical_revocation_bench`
- Lean 4 formal protocol models (`lean/TornNoteFormal/`): `cd lean && lake build` (`0` `sorry`, `0` custom axioms)
