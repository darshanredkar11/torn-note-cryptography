# AI Agent & MCP Tool Execution Guard (`torn-note-agent-guard`)

## Why Long-Lived OAuth Bearer Tokens Fail Agentic Loops
AI agents invoking privileged MCP tools (`transfer_funds`, `iam.role_grant`, `db.migrate`) face confused-deputy, prompt-injected loop replay, and argument-tampering failures when relying on reusable bearer tokens. Even a short-lived JWT lets a prompt-injected agent invoke `transfer_funds` dozens of times inside one TTL or silently alter `{"amount": 50}` to `{"amount": 50000}`.

## Protocol Architecture
`torn-note-agent-guard` wraps `POST /mcp/v1/tools/call` behind a fail-closed reverse-proxy (`McpHttpGateway`) combining:
1. **`pillars/01-core` (Hash-Native Default Profile + Bounded-Window Nullifiers + Surgical Decoys):**
   - Canonicalizes JSON arguments with recursively sorted keys (`canonicalize_json`).
   - Derives `tx_digest = BLAKE3("TORN-MCP/tx-digest/v1\0" || len(tool_name) || tool_name || len(args) || args || len(agent_session_id) || agent_session_id || step_index_be)`.
   - Binds `(aud, nonce, cb, tx_digest)` inside `derive_hash_native_action_digest` and the single-use nullifier `eta`.
   - Consumes `eta` atomically in `NullifierRegistry::commit_in_window` within `[t - Δ, t + Δ]`.
   - Enforces `delegation_depth <= max_delegation_depth` and per-leaf revocation (`SurgicalDecoyTable` without affecting healthy sibling agent tasks under the same `C_0`).
2. **`pillars/02-klein-bottle` (`KleinEdgeEngine`):**
   - Projects invalid, replayed, decoyed, expired, or argument-mutated calls to orientation $\sigma = -1$ (emitting a `203 B` raw / `271 B` base64url `OpaqueSessionToken`), returns HTTP `401 Unauthorized` at the MCP gateway, and guarantees `0` downstream tool executions and `0` `NullifierRegistry` mutations.

## HTTP Gateway Surface (`mcp-guard-server`)
| Endpoint | Auth | Behavior |
|---|---|---|
| `GET /healthz`, `GET /readyz` | Public | Liveness / readiness check (`200 OK`) |
| `POST /mcp/v1/challenge` | Public | Issues stateless `K_trap`-MAC `tn4_` nonce (`300s` TTL, `0` pre-auth RAM) |
| `POST /mcp/v1/register-root` | `Bearer <admin>` | Registers trusted `c0` batch root |
| `POST /mcp/v1/decoy` | `Bearer <admin>` | Revokes compromised `(aud, epoch_t, note_j)` leaf surgically |
| `POST /mcp/v1/tools/call` | Capability | Executes downstream tool **iff** $\sigma = +1$ (`200 OK` + `VerifiedTxnToken`); otherwise `401` (`sigma = -1`) |