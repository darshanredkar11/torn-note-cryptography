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
| `POST /mcp/v1/register-agent` | `Bearer <admin>` | Registers `agent_id`, its `root_c0_hex`, its ML-DSA-65 `public_key_hex` and its `delegation_depth` |
| `POST /mcp/v1/decoy` | `Bearer <admin>` | Revokes compromised leaf `note_j`, in every live epoch |
| `POST /mcp/v1/tools/call` | Capability | Executes downstream tool **iff** $\sigma = +1$ (`200 OK` + `VerifiedTxnToken`); otherwise `401` (`sigma = -1`) |

## What an agent signs

A hash-native proof reveals the note's secret, so the proof alone would let anyone who sees one call
build a different one. Each call therefore also carries `agent_signature_b64url`: an ML-DSA-65
signature, with context `TORN-MCP/agent-call/v1`, over these fields in order, each preceded by its
length as a 4-byte big-endian integer: `agent_id`, `agent_session_id`, `step_index` (u64), `tool_name`,
canonical arguments, `aud`, `nonce`, channel binding, `root_c0`, nullifier, `epoch_t` (u32), `note_j`
(u32), `delegation_depth` (u32). The guard refuses a call unless it is signed by the key registered for
that `agent_id`, at the registered depth, and addressed to the guard's own `aud`.

## Running it

| Variable | Meaning |
|---|---|
| `TORN_MCP_AUD` | This gateway's own name. Calls addressed elsewhere are refused |
| `TORN_MCP_ADMIN_TOKEN` | At least 24 characters |
| `TORN_MCP_MASTER_SEED_HEX` | 32 random bytes. Use a different one for each gateway |
| `TORN_MCP_WAL_DIR` | Where spent notes, registrations and decoys are kept. Not shared between gateways |

All four are required. `--dev-ephemeral` starts without them, with throwaway keys and no storage.
