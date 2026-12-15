# Klein Edge: Protocol-Agnostic Non-Orientable Edge Defense via Constant-Time $\pi_1(K)$ Filtering and Keyed Polymorphic State Multiplexing

**Abstract—** Modern credential-stuffing botnets and autonomous API fuzzers rely on explicit authentication failure feedback—HTTP `401/403` error distinctions and sub-millisecond fast-fail rejection latencies—as gradient signals to prune invalid payloads and escalate exploitation. We formalize and implement *Klein Edge* (`pillars/02-klein-bottle/src/klein-edge`), a standalone, protocol-agnostic non-orientable boundary defense that decouples edge deception from any upstream credential format. An abstract `UpstreamAuthEvaluator` trait fronts arbitrary Legacy JWT, OAuth 2.0 Opaque, FIDO2/Passkey, or MCP evaluators, projecting valid presentations onto orientation $\sigma = +1$ and invalid, replayed, or expired probes onto a shadow manifold $\sigma = -1$. Internally, every response emits a fixed **`203 B` CBOR** (`271 B` base64url) `OpaqueSessionToken` encrypted and authenticated via BLAKE3 (`TORN-SESSION-ENC/v1`, `TORN-SESSION-MAC/v1`) and padded across constant-time execution floors (`p50 = 6.206 ms` for $\sigma = +1$ vs. `p50 = 6.191 ms` for $\sigma = -1$ over `500 vs 500` samples in `--release`). On $\sigma = -1$, stateless keyed transitions execute **4-Track Keyed Polymorphic Mirroring** derived solely from secret `K_trap` in $O(1)$ server memory (`296 B` engine struct), visiting all four passive metadata tracks (`RbacVcdmGraph`, `OidcJwksMirror`, `McpToolSchemaMirror`, `MeshTopologyMirror`) across any four consecutive steps without storing per-attacker state. Furthermore, machine-checked Lean 4 proofs (`KleinBottle.lean`) and adversarial tests verify that unauthenticated probes hitting neck depth `D_neck = 4` emit audit telemetry while adding **`0` entries** to `RevocationDeltaFilter`, eliminating unauthenticated victim commitment DoS.

**Index Terms—** Non-orientable authentication, moving-target defense, constant-time padding, polymorphic tarpits, Lean 4 formal verification.

---

## I. Introduction and Decoupling from Credential Primitives

Conventional defensive proxies treat access control as a discontinuous cliff: accepted tokens trigger business logic after cryptographic checks, whereas malformed or replayed credentials abort immediately with error codes or distinct JSON schemas. Automated attackers measure both HTTP status codes and wall-clock response distributions to optimize credential enumeration, replay oracle probing, and parser Differential-Fuzzing.

*Klein Edge* (`torn-note-klein-edge`) demonstrates that topological orientation-flipping does not depend on zero-knowledge proofs or specific signature schemes. By defining a clean boundary trait `UpstreamAuthEvaluator` alongside `EdgeProtocol` (`LegacyJwt`, `OAuth2Opaque`, `Fido2Passkey`, `McpToolGuard`, `Custom`), any HTTP/RPC edge gateway can interpose a Klein Bottle filter whose external HTTP semantics are byte-length invariant (`203 B` raw / `271 B` base64url) and timing-equalized across accepted and rejected flows.

---

## II. Protocol-Agnostic Non-Orientable State Machine

### A. Orientation-Reversing Involution and Wire Symmetry
Every request arriving at `KleinEdgeEngine::evaluate_edge` invokes the registered `UpstreamAuthEvaluator`. The return branch determines the hidden internal orientation bit $\sigma \in \{+1, -1\}$:
- **Real Manifold ($\sigma = +1$):** Keys are derived via `derive_real_key(eta, epoch)` and sealed into a fixed `203 B` `OpaqueSessionToken` containing the Encrypt-then-MAC session claim block (`issued_at_ms`, `expires_at_ms`, `epoch_t`, `sub`, `aud`, `scope`, `pqc_profile`) enabling stateless cross-replica introspection without shared server session tables.
- **Shadow Manifold ($\sigma = -1$):** Keys are derived via `derive_shadow_key(eta, depth)` using domain-separated trap key `K_trap`. The same `203 B` serializer packs zero-valued claim metadata with constant ciphertext length (`203 B` raw, `271 B` base64url), accompanied by a fixed `416 B` `NextChallengeEnvelope` at `depth = 0`. Downstream resource proxies running `unseal_token_claims` inspect the authenticated internal orientation bit and fail closed whenever $\sigma = -1$.

### B. Provenance-Gated `D_neck = 4` Self-Intersection (Zero Victim DoS)
When a trapped bot iterates `depth = 0 -> 1 -> 2 -> 3 -> 4`, it crosses the manifold's self-intersection neck (`D_neck = 4`):
- **Unauthenticated Probes (`provenance_verified = false`):** Crossing `D_neck = 4` logs SIEM telemetry and marks the synthetic shadow cursor exhausted, but guarantees `RevocationDeltaFilter` writes `= 0`. An unauthenticated adversary embedding a victim identifier or `C_0` hash into garbage requests cannot trigger self-inflicted denial of service against honest principals.
- **Provenance-Verified Traps (`provenance_verified = true`):** Only after cryptographic issuer provenance has independently verified may post-provenance policy violations flag `C_0` in `RevocationDeltaFilter` and commit a trap event to external audit storage.

### C. Four-Track Keyed Polymorphic State Multiplexing
Naive static tarpits are quickly fingerprinted once scrapers notice repeated dummy responses. `KleinEdgeEngine::advance_shadow_session` instead computes deterministic, secret-keyed synthetic mirror metadata purely from `(K_trap, claimed_eta, depth)` with **zero heap retention across bots**:
1. Computes a keyed base hash over `(K_trap, claimed_eta)` and selects an odd affine stride $s \in \{1, 3\} \pmod{4}$ (coprime to `4`), indexing track $\tau = (\text{offset} + \text{depth} \cdot s) \bmod 4$. Because $\gcd(s, 4) = 1$, **any 4 consecutive depths enumerate all 4 tracks** (`RbacVcdmGraph`, `OidcJwksMirror`, `McpToolSchemaMirror`, `MeshTopologyMirror`) in a trap-keyed permutation without colliding with another `K_trap`.
2. Every `ShadowMirrorPayload` carries `passive_data_only == true`—strictly benign synthetic JSON schema descriptors, never executable code, HTML script tags, or shell instructions—sized deterministically by depth (`1,184 B` at `d=1` expanding cleanly to `13,472 B` at `d=10`).

---

## III. Evaluation (--release)

Empirical measurements collected on `klein_bench` (`SEED = 0x544f524e00000002`, `--release`) and `torn-note-klein-edge`:

| Gate / Experiment | Workload | Measured Result |
|---|---|---|
| **Wire Length Symmetry (`Gate K1`)** | $\sigma = +1$ vs. $\sigma = -1$ | Token **`203 B` (`+1` & `-1`)**; Challenge **`416 B` (`+1` & `-1`)** |
| **Constant-Time Padding (`Gate K3`)** | `500` real vs. `500` forged probes | $\sigma=+1$: `p50=6.206 ms`, `p95=6.489 ms`, `p99=9.135 ms`<br>$\sigma=-1$: `p50=6.191 ms`, `p95=6.406 ms`, `p99=6.426 ms` |
| **Bot Swarm Memory & Throughput (`Gate K2`)** | `10,000` bots × `11` steps (`110,000` reqs) | **`49,320.874 req/s`** (`2,230.293 ms`), `0` registry writes, **`296 B` server struct** ($O(1)$ per-bot RAM) |
| **Bot Ingestion Escalation (`Gate K2`)** | `depth = 0..10` | `416 B (d=0)` $\to$ `13,856 B cum. (d=4)` $\to$ `87,008 B cum. (d=10)` |
| **Unauthenticated `D_neck` DoS Gate** | `6` forged victim probes (`klein-edge`) | Telemetry logged; **victim `C_0` revocations = `0`** |
| **Protocol-Agnostic Adapters** | `LegacyJwt`, `OAuth2Opaque`, `Fido2Passkey`, `McpToolGuard` | `2/2` `torn-note-klein-edge` tests pass with identical `203 B` tokens |

Lean 4 proofs (`lean/TornNoteFormal/KleinBottle.lean`, `0` `sorry`) formally prove orientation separation, shadow state immutability on legitimate storage, unauthenticated `D_neck` victim immunity (`revoked_c0s' = revoked_c0s`), and trap isolation when `provenanceVerified = true`.
