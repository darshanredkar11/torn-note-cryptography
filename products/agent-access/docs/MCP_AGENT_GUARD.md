# AI Agent & MCP Tool Execution Guard (`torn-note-agent-guard`)

## Overview
AI agents invoking privileged MCP tools (`payments.transfer`, `iam.role_grant`, `db.migrate`) face confused-deputy, argument-tampering, and replay risks when relying on ambient long-lived bearer tokens. `torn-note-agent-guard` mints single-use Transaction Token authorizations using `pillars/01-core` Hash-Native capabilities paired with `pillars/02-klein-bottle` non-orientable absorption.

## Security Guarantees
1. **Canonical Tool-Call & Argument Binding:** Nullifier `eta` and `aud/nonce` digests commit over `tool_name` and exact `args_canonical_json` bytes. Mutating any argument digit invalidates the proof in constant time.
2. **Delegation Depth Bounding:** Enforces `delegation_depth <= max_delegation_depth`; over-delegated calls twist onto $\sigma = -1$ without mutating `NullifierRegistry`.
3. **Surgical Agent-Leaf Revocation:** Compromised delegated leaves can be decoyed individually (`decoy_agent_leaf`) with zero impact on healthy sibling calls under the same `C_0`.
4. **Fixed `203 B` Wire Output:** Emits identical `203 B` `OpaqueSessionToken` frames across `+1` and `-1`.
