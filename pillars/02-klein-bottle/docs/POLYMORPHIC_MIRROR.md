# Keyed Polymorphic Mirroring & 4-Track State Multiplexing (`klein-edge`)

**Component:** [`pillars/02-klein-bottle/src/klein-edge/src/lib.rs`](../src/klein-edge/src/lib.rs)

## 1. Protocol-Agnostic Integration (`UpstreamAuthEvaluator`)
Instead of binding non-orientable $\sigma \in \{+1, -1\}$ routing exclusively to COSE VPs, `KleinEdgeEngine` accepts any implementation of:
```rust
pub trait UpstreamAuthEvaluator {
    fn evaluate(&mut self, req: EdgeEvalRequest<'_>) -> EdgeEvalDecision;
}
```
Built-in standalone evaluators cover:
- `LegacyJwtEvaluator` (`EdgeProtocol::LegacyJwt`): HS256 JWT validation + `exp` + `jti` anti-replay set.
- `OAuth2OpaqueEvaluator` (`EdgeProtocol::OAuth2Token`): Opaque bearer secret + audience + expiry verification.
- `Fido2PasskeyEvaluator` (`EdgeProtocol::Fido2Passkey`): Challenge-bound credential assertion + monotonic `signCount`.
- `McpToolGuardEvaluator` (`EdgeProtocol::McpToolCall`): Tool execution assertion bound to `(tool_name, args_digest, aud, nonce)`.

## 2. 4-Track Polymorphic Shadow Mirror ($\sigma = -1$)
At each stateless shadow step (`step_labyrinth_stateless`), `select_shadow_track(claimed_eta, depth)` selects deterministically from `K_trap`:
- **Track 0 (`RbacVcdmGraph`):** Passive W3C VCDM schema & `rbacEdges` fanout metadata.
- **Track 1 (`OidcJwksMirror`):** Passive OIDC discovery / `kid` rotation metadata hints.
- **Track 2 (`McpToolSchemaMirror`):** Passive JSON-RPC MCP `inputSchema` object definitions.
- **Track 3 (`MeshTopologyMirror`):** Passive virtual peer / `psi_window` routing digests.

**Safety Constraints:**
1. **Passive Data Only:** Every generated mirror header contains strictly declarative JSON metadata—never HTML, `<script>`, `eval`, or executable command payloads.
2. **Invariant `203 B` Token Frame:** `OpaqueSessionToken` remains fixed at `203 B` raw (`16 B nonce + 128 B ciphertext + 32 B BLAKE3 MAC`) regardless of track or orientation.
3. **$O(1)$ Server RAM:** All mirror payloads are computed on the fly from `K_trap`, `claimed_eta`, and `depth` with zero per-session heap growth.
4. **Provenance-Gated Revocation (`GAP-007`):** `verified_c0_eligible_for_revocation` is `true` at `d >= D_neck` strictly when `c0_provenance_verified == true`.
