/**
 * Lightweight TypeScript client/middleware helpers for `torn-note-agent-guard`
 * (`products/agent-access`), implementing RFC 8785-style sorted JSON canonicalization
 * and fail-closed MCP tool-call enforcement over HTTP (`POST /mcp/v1/tools/call`).
 */

export interface HashNativeSpendProofJson {
  epoch_t: number;
  note_j: number;
  t_max: number;
  max_k: number;
  salt: number[];
  leaf_secret: number[];
  merkle_path: number[][];
}

export interface McpToolCallPayload {
  agent_id: string;
  agent_session_id: string;
  step_index: number;
  tool_name: string;
  arguments: unknown;
  aud: string;
  nonce: string;
  channel_binding_hex: string;
  root_c0_hex: string;
  nullifier_hex: string;
  proof: HashNativeSpendProofJson;
  delegation_depth?: number;
  /** ML-DSA-65 signature by the agent's registered key over every field above. */
  agent_signature_b64url: string;
}

export interface VerifiedTxnToken {
  active: boolean;
  txn_id: string;
  sub: string;
  agent_session_id: string;
  step_index: number;
  aud: string;
  tool_name: string;
  tx_digest_hex: string;
  args_digest_hex: string;
  delegation_depth: number;
  expires_at_ms: number;
}

export interface McpToolCallResult {
  admitted: boolean;
  orientation: 1 | -1;
  token_b64url: string;
  txn_token?: VerifiedTxnToken;
  tool_result?: unknown;
  error?: string;
}

/**
 * Recursively canonicalize JSON objects with lexicographically sorted keys,
 * matching `torn_note_agent_guard::canonicalize_json`.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys
    .map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`)
    .join(",")}}`;
}

export async function requestMcpChallenge(
  guardBaseUrl: string
): Promise<{ nonce: string; issued_at_ms: number; expires_at_ms: number }> {
  const res = await fetch(`${guardBaseUrl.replace(/\/$/, "")}/mcp/v1/challenge`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  if (!res.ok) {
    throw new Error(`MCP challenge failed with HTTP ${res.status}`);
  }
  return res.json();
}

/**
 * Submit a single-use 4-anchor Hash-Native MCP tool call through the fail-closed gateway.
 * Replayed, mutated-argument, or decoyed invocations return HTTP 401 with `admitted=false`
 * and a symmetric 271 B base64url shadow token.
 */
export async function executeGuardedMcpToolCall(
  guardBaseUrl: string,
  payload: McpToolCallPayload
): Promise<{ status: number; response: McpToolCallResult }> {
  const res = await fetch(`${guardBaseUrl.replace(/\/$/, "")}/mcp/v1/tools/call`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const response = (await res.json()) as McpToolCallResult;
  return { status: res.status, response };
}
