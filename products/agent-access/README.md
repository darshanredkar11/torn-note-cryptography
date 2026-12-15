# Product: AI Agent & MCP Tool Execution Guard (`products/agent-access`)

Single-use, argument-bound **RFC 8693 + IETF Transaction Tokens (`txn_token`)** for AI Agents and Model Context Protocol (MCP) tool servers (`torn-note-agent-guard`).

Combines:
- **`pillars/01-core` (Hash-Native Default Profile + Surgical Decoys):** `~250 B` capability proofs bound deterministically to `(agent_id, tool_name, args_canonical_json, aud, nonce, channel_binding)` with single-leaf revocation (`decoy_agent_leaf`) that leaves sibling agent leaves untouched.
- **`pillars/02-klein-bottle` (`torn-note-klein-edge`):** Fixed `203 B` (`271 B` b64url) `OpaqueSessionToken` + `ConstantTimeTwistPadder` + Track-2 passive MCP schema mirroring for tampered tool payloads, delegation-depth overflows, or replayed execution assertions.

## Directory Layout

- [`src/agent-guard/`](src/agent-guard/) — `torn-note-agent-guard` crate (`McpAgentAccessGuard`, `McpTransactionRequest`, `VerifiedTxnToken`, integration tests)
- [`docs/MCP_AGENT_GUARD.md`](docs/MCP_AGENT_GUARD.md) — Protocol flow & IETF Transaction Token binding guide
