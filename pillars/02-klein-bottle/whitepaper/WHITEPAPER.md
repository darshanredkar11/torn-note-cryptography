# Klein Edge Whitepaper (`v1.0.0`): Protocol-Agnostic Non-Orientable Edge Defense

## Overview
Security edges leak exploit feedback whenever malformed JWTs, replayed OAuth presentations, failed Passkey assertions, or tampered MCP calls fail faster or return shorter/distinct HTTP frames than legitimate requests. **Klein Edge** (`pillars/02-klein-bottle/src/klein-edge`) turns authentication boundaries into a **protocol-agnostic non-orientable surface**:

- **Pluggable `UpstreamAuthEvaluator` Trait:** Drop cleanly in front of **Legacy JWT**, **OAuth 2.0 Opaque**, **FIDO2/Passkey**, **MCP Tool Guards**, or custom verifiers with zero coupling to Torn Note capabilities.
- **Byte-for-Byte Wire Symmetry:** Both $\sigma = +1$ (Real) and $\sigma = -1$ (Shadow) emit **`203 B` raw (`271 B` base64url)** `OpaqueSessionToken` payloads sealed with Encrypt-then-MAC BLAKE3 keys (`TORN-SESSION-ENC/v1`, `TORN-SESSION-MAC/v1`) and `416 B` `NextChallengeEnvelope` responses.
- **Constant-Time Twist Padding:** `ConstantTimeTwistPadder` normalizes branch execution distributions (`500 vs 500` `--release`: $\sigma = +1$ `p50 = 6.206 ms`, `p95 = 6.489 ms`; $\sigma = -1$ `p50 = 6.191 ms`, `p95 = 6.406 ms`).
- **4-Track Keyed Polymorphic Mirroring ($O(1)$ Host RAM):** Trapped $\sigma = -1$ scanners advance through a keyed permutation over four strictly passive JSON metadata tracks (`RbacVcdmGraph`, `OidcJwksMirror`, `McpToolSchemaMirror`, `MeshTopologyMirror`) driven by odd stride $s \in \{1, 3\} \pmod{4}$ from `(K_trap, claimed_eta)`. Across `10,000` concurrent bots $\times$ `11` steps (`110,000` reqs), throughput reached **`49,320.874 req/s`** with **`296 B` server struct** (`0` nullifier writes).
- **Zero Unauthenticated `D_neck` DoS:** `KleinBottle.lean` formally proves `provenanceVerified = false` keeps `revoked_c0s' = revoked_c0s` at `D_neck = 4`, blocking attackers from auto-revoking victim identifiers via forged probes.
