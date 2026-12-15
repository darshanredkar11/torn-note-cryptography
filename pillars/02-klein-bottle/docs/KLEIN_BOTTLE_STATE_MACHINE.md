# Torn Note `v0.3.5` — Klein Bottle Cryptographic State Machine

> **Active Defense Layer (Pre-Adapter Freeze Baseline)**  
> **Implementation:** [`rust/vc-envelope/src/klein_manifold.rs`](../rust/vc-envelope/src/klein_manifold.rs) · **Telemetry Policy:** [`rust/trust-log/src/policy.rs`](../rust/trust-log/src/policy.rs) · **Edge CRL Sync:** [`rust/nullifier-registry/src/gossip.rs`](../rust/nullifier-registry/src/gossip.rs)  
> **Verification Suites:** [`adversarial_klein_bottle.rs`](../rust/vc-envelope/tests/adversarial_klein_bottle.rs) (Gates K1–K4) · [`klein_bench.rs`](../rust/vc-envelope/examples/klein_bench.rs) (`SEED=0x544F524E_00000002`)

---

## 1. Motivation: Eliminating the `401 / 403` Rejection Oracle

Conventional authentication and API gateways implement an **orientable sphere topology**: valid inputs stay inside, invalid inputs hit a hard boundary and receive an explicit rejection (`401 Unauthorized`, `403 Forbidden`, or fast-fail JSON errors). Autonomous AI red-team agents exploit these explicit rejection boundaries as high-signal feedback oracles for rapid mutation search, prompt/payload fuzzing, and timing side-channel inference.

Torn Note `v0.3.5` replaces binary `Accept / Reject` rejection walls with a **non-orientable Klein Bottle transition function** (`KleinBottleStateMachine`) parameterized by an internal, wire-hidden orientation bit:

$$\sigma \in \{+1, -1\}$$

Every input byte sequence—whether a valid `v0.3.0` `Plonky3` channel-bound presentation, a tampered STARK proof, a replayed token, a 1-bit `channel_binding` mutation, or arbitrary HTTP fuzzing garbage—maps **totally** to a structurally identical `http_status = 200` CBOR response `(OpaqueSessionToken, NextChallengeEnvelope)`.

```mermaid
flowchart LR
    Req["Incoming Presentation / Probe (vp_bytes)"] --> Gate["verify_and_spend_vp_channel_bound + ConstantTimeTwistPadder"]
    Gate -->|"Valid Plonky3 AIR + Window + Channel Binding + Unspent eta"| PlusOne["Orientation sigma = +1 (Real Manifold)"]
    Gate -->|"Any Failure: Tamper / Replay / Mutation / Revoked / Fuzz"| Twist["Half-Twist -> Orientation sigma = -1 (Shadow Manifold)"]

    PlusOne --> Burn["NullifierRegistry::commit_in_window (commitCount = 1)"]
    Burn --> RealWire["Wire: 203B OpaqueSessionToken + 416B NextChallengeEnvelope"]

    Twist --> ZeroWrite["Zero NullifierRegistry Writes (delta = 0) & O(1) Server RAM (296B)"]
    ZeroWrite --> FakeWire["Wire: 203B OpaqueSessionToken + 416B NextChallengeEnvelope"]
    FakeWire -->|"Bot Sends Follow-up Requests"| Labyrinth["advance_shadow_session: Stateless O(2^d) -> O(N) Synthetic Graph"]
    Labyrinth -->|"depth < D_neck"| FakeWire
    Labyrinth -->|"depth >= D_neck (Self-Intersection 'The Neck')"| Neck["Signed KleinTrapTelemetry -> TrustLog + RevocationDeltaFilter.flag_klein_trap(C0)"]
    Neck -.->|"Edge Gossip Sync"| HonestEdge["Honest Edge Verifiers Reject claimed_c0"]
```

---

## 2. Formal Construction

### 2.1 Total Transition Function (`KleinBottleStateMachine::transition`)

Given raw client bytes `vp_bytes`, verifier context `KleinExpectedContext`, and `NullifierRegistry`:

1. **Pre-Validation Extraction (`extract_claimed_claims_best_effort`):** Extracts `(claimed_c0, claimed_eta)` if present in CBOR/COSE framing, or falls back deterministically to domain-separated `BLAKE3` digests over `vp_bytes`. Computes `channel_fingerprint = BLAKE3("TORN-KLEIN/chan-fp/v1\0" || len(aud) || aud || len(nonce) || nonce || channel_binding)`.
2. **Hardened Channel-Bound Verification:** Invokes [`verify_and_spend_vp_channel_bound`](../rust/vc-envelope/src/cose_vcdm.rs) (verifying `COSE_Sign1`, `DelegationVc` $\to$ `BatchManifestVc` chaining, RFC 9942 witness quorum $2k > n + f$, `Plonky3Ratchet` / attested `Plonky3FoldedSpend` STARKs, `EpochWindow`/`EpochGate`, and `(aud, nonce, channel_binding)`).
3. **Orientation Branching:**
   - **$\sigma = +1$ (Real Manifold):** Only reached on `Ok(SpendReceipt)`. Derives `K_real = BLAKE3("TORN-KLEIN/real/v1\0" || K_trap || eta || depth)`.
   - **$\sigma = -1$ (Shadow Manifold):** Reached on **every** error variant. **Never mutates or allocates in `NullifierRegistry`**. Derives:
     $$K_{\text{shadow}} = \text{BLAKE3}(\text{"TORN-KLEIN/shadow/v1\0"} \parallel K_{\text{trap}} \parallel \text{claimed\_eta} \parallel \text{depth})$$
4. **Sealed Wire Output (`203 B` Token + `416 B` Challenge):**
   - `OpaqueSessionToken` packs bounded Klein/session state (`orientation`, `depth`, `issued_at_ms`, `expires_at_ms`, `epoch_t`, `claimed_c0`, `claimed_eta`, `channel_fp`, `pqc_profile`, `scope`) inside a fixed **128-byte** ciphertext under `K_enc = BLAKE3::derive_key("TORN-SESSION-ENC/v1", K_trap)` (or Klein trap stream for anonymous labyrinth probes) and a `32`-byte keyed `BLAKE3` MAC compared in constant time.
   - Serialized wire size is strictly **203 bytes** (`271 B` base64url) for `OpaqueSessionToken` and **416 bytes** (`555 B` base64url) for initial `NextChallengeEnvelope` on **every** transition regardless of $\sigma$.

### 2.2 Constant-Time Twist Padder (`ConstantTimeTwistPadder`)

If an invalid STARK or malformed CBOR probe failed fast in `0.02 ms` while valid `Plonky3` + `COSE_Sign1` + RFC 9942 verification took `~5 ms`, bots could detect $\sigma = -1$ via a timing side channel.

In `v1.0.0`, `torn-note-server` enables a `6,000 µs` (`TORN_PADDER_FLOOR_US`, opt-out via `--disable-padder`) `ConstantTimeTwistPadder` by default. `ConstantTimeTwistPadder::calibrated()` / `fixed_floor(...)` enforces uniform constant-time latency with deterministic keyed jitter until `Instant::now() >= deadline` on **both** $\sigma = +1$ and $\sigma = -1$ paths.

### 2.3 Stateless Labyrinth (`advance_shadow_session`) & Provenance-Gated "Neck" ($D_{\text{neck}}$)

When a bot continues probing with its `OpaqueSessionToken`, `advance_shadow_session` unseals the token using `K_trap` (`~1 µs`, **zero server session map**):

- **Server RAM:** Strictly **$O(1)$ (`296` bytes** struct footprint in Rust, zero per-bot allocations).
- **Bot Payload Growth:** On $\sigma = -1$, deterministically expands `delegation_scope_blob` length at step $d = \text{depth} + 1$ as:
  $$L(d) = \min\!\Big(256 \cdot 2^{\min(d, 5)} + 512 \cdot d,\; L_{\max}\Big), \quad L_{\max} = 262{,}144\text{ B}$$
  injecting plausible nested W3C VCDM 2.0 `rbacEdges` fanout graphs (`1,184 B` at `d=1` escalating monotonically to `13,472 B` per step at `d=10`, **`87,008 B`** cumulative per bot over 11 requests) to exhaust bot heap and LLM/agent context windows.
- **The "Neck" ($d \ge D_{\text{neck}}$, default $D_{\text{neck}} = 4$) & Victim $C_0$ DoS Immunity (`GAP-007`):**
  1. Emits a signed `KleinTrapTelemetry` event (`TrustLogEvent::KleinTrap`) into `TrustLog` and marks the trap session exhausted.
  2. **Provenance Check:** Flags `claimed_c0` inside `RevocationDeltaFilter::flag_klein_trap` **only when `provenance_verified == true`** (`DelegationVc` + `BatchManifestVc` signatures verified before a post-provenance fault). Unauthenticated garbage probes embedding a victim's $C_0$ write **`0` entries** to `RevocationDeltaFilter` (`unauthenticated_neck_preserves_revoked_c0` in `KleinBottle.lean`).

---

## 3. Verification Gates & `--release` Benchmarks (`SEED=0x544F524E_00000002`)

Executed after final edit with zero compiler warnings:

```sh
cd rust && CARGO_INCREMENTAL=0 RUSTFLAGS="-C debuginfo=0" cargo test --offline --workspace --all-targets
cd rust && SEED=0x544F524E_00000002 CARGO_INCREMENTAL=0 cargo run --offline --release --example klein_bench
```

### 3.1 Gate K1–K4 Summary

| Gate | Invariant Verified | Outcome | Observed Evidence |
|---|---|---|---|
| **Gate K1** | Wire, schema & entropy indistinguishability ($\sigma = +1$ vs $\sigma = -1$) | **PASS** | `OpaqueSessionToken` = `203 B` (`+1` & `-1`); `NextChallengeEnvelope` = `416 B` (`+1` & `-1`) |
| **Gate K2** | Zero registry pollution & $O(1)$ server RAM across `100k+` swarm requests | **PASS** | `10,000` bots $\times$ `11` steps (`110,000` requests) in `2,152.937 ms` (`51,092.995 req/s`); `registry_nullifier_delta = 0`; `server_struct = 296 B` |
| **Gate K3** | Constant-time orientation-flip indistinguishability (`500` real vs `500` forged) | **PASS** | $\sigma = +1$: `p50=5.797 ms`, `p95=6.005 ms`, `p99=7.156 ms` \| $\sigma = -1$: `p50=5.781 ms`, `p95=5.991 ms`, `p99=6.012 ms` |
| **Gate K4** | Self-intersection "Neck" (`D_neck = 4`) telemetry & Delta CRL block | **PASS** | Appended `TrustLogEvent::KleinTrap` (`tree_size = 3`, RFC 9942 verified); `RevocationDeltaFilter::is_commitment_revoked(claimed_c0) = true` |

### 3.2 Measured Bot Labyrinth Escalation Curve (`klein_bench`)

| Depth ($d$) | Server Per-Bot State | Step Envelope Size (`bytes`) | Cumulative Bot Ingestion (`bytes`) | Neck Status |
|---:|---:|---:|---:|---|
| `0` (`transition`) | `0 B` | `416` | `416` | Entry onto $\sigma = -1$ |
| `1` | `0 B` | `1,184` | `1,600` | Interior Labyrinth |
| `2` | `0 B` | `2,208` | `3,808` | Interior Labyrinth |
| `3` | `0 B` | `3,744` | `7,552` | Interior Labyrinth |
| `4` | `0 B` | `6,304` | `13,856` | **Neck Triggered** (`TrustLog` + CRL) |
| `5` | `0 B` | `10,912` | `24,768` | Escalating Shadow Graph |
| `6` | `0 B` | `11,424` | `36,192` | Escalating Shadow Graph |
| `7` | `0 B` | `11,936` | `48,128` | Escalating Shadow Graph |
| `8` | `0 B` | `12,448` | `60,576` | Escalating Shadow Graph |
| `9` | `0 B` | `12,960` | `73,536` | Escalating Shadow Graph |
| `10` | `0 B` | `13,472` | `87,008` | Escalating Shadow Graph |

### 3.3 Gate K5 — Lean 4 Formal Proof Verification (`KleinBottle.lean`)

The total non-orientable state machine transitions (`transition`, `advance_shadow_session`, and `advance_shadow_n`) are formalized in [`lean/TornNoteFormal/KleinBottle.lean`](../lean/TornNoteFormal/KleinBottle.lean) with **zero `sorry`s**, **zero warnings**, and **zero custom axioms**:

```sh
cd lean && lake build
```

All four Gate K5 theorems verify constructively against standard Lean foundations (`#print axioms`):

| Theorem | Invariant Formally Proved | Axioms Used |
|---|---|---|
| `shadow_is_absorbing` | Once `sigma = Orientation.Shadow`, no finite sequence `advance_shadow_n n` ever produces `Orientation.Real` (`orientation = .Shadow`, depth increments monotonically, `claimedC0` / `claimedEta` preserved) | `propext`, `Classical.choice`, `Quot.sound` |
| `shadow_zero_registry_pollution` | For any non-admissible input (`isAdmissibleSpend = false`), `(transition s inp).next_state.registry = s.registry` and `orientation = .Shadow` | `propext` |
| `real_single_spend_conservation` | Any admissible `Orientation.Real` transition burns `inp1.eta` such that any subsequent `transition` with `inp2.eta = inp1.eta` flips to `Orientation.Shadow` without mutating `registry` | `propext`, `Classical.choice`, `Quot.sound` |
| `neck_revocation_termination` | Stepping an `Orientation.Shadow` token until `token.depth + n >= s.d_neck` deterministically inserts `claimedC0` into `revoked_c0s` and appends telemetry to `trust_log` | `propext`, `Classical.choice`, `Quot.sound` |
