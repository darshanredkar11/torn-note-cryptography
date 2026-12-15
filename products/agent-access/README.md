# Product: AI Agent & MCP Tool Execution Guard (`products/agent-access`)

Single-use, 4-anchor **RFC 8693 + IETF Transaction Tokens (`txn_token`)** for AI Agents and Model Context Protocol (MCP) tool servers (`torn-note-agent-guard`).

## Four-Anchor Tool-Call Binding
Every privileged MCP call (`POST /mcp/v1/tools/call`) binds four independent cryptographic anchors into its single-use Hash-Native capability (`~0.5–1.2 KB` COSE / `~250 B` CBOR proof, sub-millisecond verification):
1. **`aud`**: Target MCP server or internal microservice URI (`mcp://treasury.internal`).
2. **`nonce`**: Per-invocation stateless `tn4_`-prefixed BLAKE3-MAC challenge issued via `POST /mcp/v1/challenge` (`300s` TTL, consumed on admission).
3. **`cb`**: 32-byte mTLS / workload-identity channel binding (`channel_binding_hex`).
4. **`tx_digest`**: Canonical BLAKE3 hash of `(tool_name, canonical_sorted_arguments_json, agent_session_id, step_index)`.

## Directory Layout
- [`src/agent-guard/src/lib.rs`](src/agent-guard/src/lib.rs) — `McpAgentAccessGuard`, `McpHttpGateway`, canonical sorted JSON (`canonicalize_json`), `derive_mcp_tx_digest`, stateless `tn4_` challenges, and fixed `203 B` (`271 B` b64url) Klein Edge absorption
- [`src/agent-guard/src/bin/mcp_guard_server.rs`](src/agent-guard/src/bin/mcp_guard_server.rs) — Standalone HTTP/1.1 reverse-proxy guard (`mcp-guard-server`)
- [`src/agent-guard/tests/agent_guard_tests.rs`](src/agent-guard/tests/agent_guard_tests.rs) — Regression gates including `agent_guard_blocks_prompt_injected_replay_and_arg_mutation`
- [`src/ts/mcp-agent-guard.ts`](src/ts/mcp-agent-guard.ts) — TypeScript/MCP client middleware & sorted JSON canonicalizer
- [`docs/MCP_AGENT_GUARD.md`](docs/MCP_AGENT_GUARD.md) — Architecture, Threat Model & Wire Endpoints
- [`docs/AGENT_SECURITY_ONE_PAGER.md`](docs/AGENT_SECURITY_ONE_PAGER.md) — 1-Page AI Agent & MCP Security Brief