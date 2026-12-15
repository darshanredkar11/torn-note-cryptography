# Klein Edge: Non-Orientable Protocol-Agnostic Edge Defense with Keyed Polymorphic Mirroring

**Pillar 2 (`pillars/02-klein-bottle`) · Version `1.0.0`**

Traditional API gateways implement an orientable boundary: invalid credentials fail fast with HTTP `401/403` and distinct error shapes or timings, giving automated fuzzers and LLM probing agents high-bandwidth feedback. **Klein Edge** extracts Torn Note's non-orientable $\sigma \in \{+1, -1\}$ transition engine into a standalone `torn-note-klein-edge` crate capable of protecting **any** upstream authenticator (`LegacyJwt`, `OAuth2Token`, `Fido2Passkey`, `McpToolCall`) through the `UpstreamAuthEvaluator` trait.

Authenticated calls traverse $\sigma = +1$ and seal claims inside a `203 B` (`271 B` base64url) Encrypt-then-MAC `OpaqueSessionToken`. Unauthenticated, replayed, or forged calls half-twist onto $\sigma = -1$, returning wire-identical `203 B` tokens padded in constant time (`ConstantTimeTwistPadder`), then route follow-up probes statelessly through a **4-Track Keyed Polymorphic Mirror** synthesizing escalating passive metadata in $O(1)$ server memory while shielding legitimate subject identifiers from unauthenticated `D_neck` revocation DoS.
