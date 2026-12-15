# Single-Use 4-Anchor Capabilities for AI Agents & MCP Tool Execution

**Problem: Prompt-Injected Replay & Parameter Drift Inside Bearer Token Windows**
AI agents calling Model Context Protocol (MCP) tools (`transfer_funds`, `iam.role_grant`, `db.migrate`) typically carry reusable OAuth 2.0 bearer tokens or short-lived JWTs (including proposed IETF Transaction Tokens). Even a `60s` JWT creates three structural vulnerabilities once untrusted documents enter an agent's context window:
1. **Runaway / Prompt-Injected Loop Replay:** A captured bearer token lets a hijacked agent execute `transfer_funds(amount=50, to="vendor-a")` dozens of times inside a single token TTL.
2. **Silent Argument Tampering:** Coarsely scoped tokens allow an attacker to mutate `{"amount": 50}` into `{"amount": 50000}` without invalidating credential signatures.
3. **Coarse Revocation Blast Radius:** Revoking a compromised agent sub-task's parent key disconnects healthy sibling agent pipelines running under the same root delegation.

---

**Solution: Torn Note Agent Guard (`products/agent-access`)**
`torn-note-agent-guard` interposes a drop-in RFC 8693 / HTTP / Envoy-compatible reverse-proxy guard (`POST /mcp/v1/tools/call`) combining **Hash-Native 4-Anchor Single-Use Capabilities (`pillars/01-core`)** with **Klein Edge Non-Orientable Filtering (`pillars/02-klein-bottle`)**.

Every privileged tool call binds all **4 anchors** simultaneously into both its compact capability proof and its one-time nullifier `eta`:
- **`aud`:** Exact target MCP server / microservice URI (`mcp://treasury.internal`).
- **`nonce`:** Stateless `tn4_` BLAKE3-MAC challenge issued per tool invocation (`0 B` pre-auth RAM).
- **`cb`:** 32-byte mTLS / workload-identity channel binding (`channel_binding_hex`).
- **`tx_digest`:** Canonical BLAKE3 digest over `(tool_name, sorted_arguments_json, agent_session_id, step_index)`.

**Execution Semantics:**
- **Valid 1st Call ($\sigma = +1$):** Atomically commits `eta` inside a bounded `[t - Δ, t + Δ]` self-evicting nullifier window, emits a `VerifiedTxnToken` + symmetric **`271 B` base64url (`203 B` raw)** token, and returns `200 OK` from the downstream tool.
- **Replay, Arg Mutation, or Decoy ($\sigma = -1$):** Fails 4-anchor verification before mutating any state, emits a wire-indistinguishable `271 B` shadow token, returns **`401 Unauthorized`** at the gateway (`0` downstream tool executions, `0` nullifier writes), and traps runaway fuzzing loops in passive `O(1)` schema mirroring.
- **Surgical Sub-Task Isolation:** `POST /mcp/v1/decoy` isolates a compromised `(aud, epoch_t, note_j)` leaf immediately without invalidating healthy sibling agents sharing root `C_0`.

---

**Verified `--release` Performance & Wire Budget**

| Metric | Hash-Native (`max_k = 16`) | Hash-Native (`max_k = 1,024`) | Notes |
|---|---:|---:|---|
| **Capability Wire Size (`COSE_Sign1`)** | **`535 B`** (`424 B` CBOR) | **`727 B`** (`795 B` CBOR) | Fits legacy HTTP headers; zero elliptic curves in Merkle path |
| **Client Prove + Issue Latency** | **`54.61 µs`** | **`35.25 µs`** | Sub-millisecond overhead per MCP step |
| **Gateway Verify + Spend Latency** | **`165.84 µs`** | **`105.54 µs`** | Atomic `NullifierRegistry` + `SurgicalDecoyTable` check |
| **Gateway Response Token (`+1` / `-1`)** | **`203 B` raw (`271 B` b64url)** | **`203 B` raw (`271 B` b64url)** | Byte-length symmetric across accepted & rejected calls |

- **Live Multi-Process Black-Box E2E (`TEST-9`, `mcp-guard-server` over TCP):** `transfer_funds(amount=50, to="vendor-a")` $\to$ `200 OK` (`exec_count=1`); prompt-injected replay $\to$ `401` (`exec_count` stays `1`); mutated `amount=50000` $\to$ `401`; surgical decoy on leaf `#3` $\to$ `401` while healthy sibling leaf `#4` executes (`200 OK`, `exec_count=2`) in **`1.906 ms`**.

---

**Pilot Evaluation Criteria (2-Week Integration)**
1. **Fail-Closed Replay Containment:** Replay `100%` of captured MCP `POST /mcp/v1/tools/call` payloads; confirm `0` duplicate downstream executions.
2. **Argument-Integrity Binding:** Fuzz numeric/string tool arguments across key permutations and mutations; confirm `0` executions outside canonical `tx_digest`.
3. **Sub-Task Blast-Radius Containment:** Trigger `POST /mcp/v1/decoy` on one rogue sub-agent leaf while concurrent healthy sub-agents sustain `100%` task completion.
4. **Latency Overhead Budget:** Confirm `< 1 ms` added cryptographic capability verification per tool hop (`< 0.2 ms` Hash-Native `--release`).
