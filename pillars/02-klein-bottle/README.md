# Pillar 2: Klein Edge (`pillars/02-klein-bottle`)

**Protocol-Agnostic Non-Orientable Edge Defense & Keyed Polymorphic Shadow Mirror (`torn-note-klein-edge`)**

`klein-edge` decouples the Klein Bottle active defense state machine from Torn Note's credential layer so **any** authentication protocol—**Legacy HS256 JWT**, **OAuth 2.0 opaque tokens**, **FIDO2 / Passkey assertions**, **MCP Agent Tool Calls**, or **Torn Note capabilities**—can run behind a constant-time, zero-`401`/`403`-oracle defense boundary via the pluggable `UpstreamAuthEvaluator` trait.

## Key Properties

1. **Zero Oracle & Fixed `203 B` Wire Symmetry:** Every transition emits HTTP `200 OK` with an identical fixed **`203 B` raw (`271 B` base64url)** `OpaqueSessionToken` whether $\sigma = +1$ (authenticated) or $\sigma = -1$ (shadow trap), padded by `ConstantTimeTwistPadder`.
2. **4-Track Keyed Polymorphic Mirroring (Passive Data Only):** On $\sigma = -1$, `KleinEdgeEngine::step_labyrinth_stateless` multiplexes deterministically across 4 strictly passive metadata tracks (`Track 0: RBAC/VCDM`, `Track 1: OIDC/JWKS`, `Track 2: MCP Schema`, `Track 3: Mesh Routing`) synthesized in $O(1)$ server RAM from `K_trap`, never executing scripts or storing per-attacker state.
3. **Victim `C_0` / Subject DoS Immunity (`GAP-007`):** Reaching `D_neck` emits telemetry and rate-limit signals, marking `verified_c0_eligible_for_revocation = true` **only** when `provenance_verified == true`.

## Directory Layout

- [`src/klein-edge/`](src/klein-edge/) — Standalone crate with `KleinEdgeEngine`, `UpstreamAuthEvaluator`, `LegacyJwtEvaluator`, `OAuth2OpaqueEvaluator`, `Fido2PasskeyEvaluator`, `McpToolGuardEvaluator`
- [`docs/`](docs/) — [`KLEIN_BOTTLE_STATE_MACHINE.md`](docs/KLEIN_BOTTLE_STATE_MACHINE.md) and [`POLYMORPHIC_MIRROR.md`](docs/POLYMORPHIC_MIRROR.md)
- [`whitepaper/WHITEPAPER.md`](whitepaper/WHITEPAPER.md) & [`ieee-paper/IEEE_PAPER.md`](ieee-paper/IEEE_PAPER.md)
- [`proofs/`](proofs/) — `KleinBottle.lean` & polymorphic mirror verification record
