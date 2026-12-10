export type HashProfile = "BLAKE3" | "SHAKE256";

export interface DeviceState {
  readonly s0_raw: number[];
  readonly epoch_secret_raw: number[];
  readonly c0: number[];
  readonly epoch_t: number;
  readonly t_max: number;
  readonly max_k: number;
  readonly note_cursor: number;
  readonly hash_profile: HashProfile;
  readonly checkpoint: string;
  readonly holder_sk_bytes: number[];
}

export interface LeafAddressContext {
  readonly leaf_addr: number[];
  readonly epoch_t: number;
  readonly leaf_idx: number;
  readonly single_pass_ttl: number;
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function bytesToHex(bytes: number[]): string {
  return bytes.map((b) => (b & 0xff).toString(16).padStart(2, "0")).join("");
}

/**
 * Format an RFC 8693 OAuth 2.0 Token Exchange POST body carrying the COSE AuthorizationVp.
 * Enforces POST-body ingress strictly (never passes proofs in URL query strings, cookies, or headers).
 */
export function buildRfc8693TokenExchangeBody(params: {
  vpCose: Uint8Array;
  aud: string;
  nonce: string;
  channelBindingHex: string;
  pqcProfile: "plonky3-blake3" | "plonky3-shake256";
  leafContext?: LeafAddressContext;
}): URLSearchParams {
  if (!params.aud || !params.nonce) {
    throw new Error("aud and nonce are required");
  }
  const form = new URLSearchParams();
  form.set("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange");
  form.set("subject_token_type", "urn:torn-note:params:oauth:token-type:cose-vp");
  form.set("subject_token", toBase64Url(params.vpCose));
  form.set("audience", params.aud);
  form.set("nonce", params.nonce);
  form.set("channel_binding", params.channelBindingHex);
  form.set("pqc_profile", params.pqcProfile);
  if (params.leafContext) {
    form.set("epoch_t", String(params.leafContext.epoch_t));
    form.set("leaf_addr", bytesToHex(params.leafContext.leaf_addr));
    form.set("leaf_idx", String(params.leafContext.leaf_idx));
    form.set("leaf_ttl", String(params.leafContext.single_pass_ttl));
  }
  return form;
}

/**
 * Submit a minted AuthorizationVp to torn-note-server via POST /v1/oauth/token.
 */
export async function exchangeTokenOverPostBody(params: {
  serverBaseUrl: string;
  tenantId?: string;
  vpCose: Uint8Array;
  aud: string;
  nonce: string;
  channelBindingHex: string;
  pqcProfile: "plonky3-blake3" | "plonky3-shake256";
  leafContext?: LeafAddressContext;
}): Promise<{
  access_token: string;
  issued_token_type: string;
  token_type: string;
  expires_in: number;
  next_challenge: string;
}> {
  const form = buildRfc8693TokenExchangeBody(params);
  const res = await fetch(`${params.serverBaseUrl.replace(/\/+$/, "")}/v1/oauth/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      "X-Tenant-Id": params.tenantId ?? "default",
    },
    body: form.toString(),
  });
  if (!res.ok) {
    throw new Error(`torn-note-server rejected token exchange: HTTP ${res.status}`);
  }
  return (await res.json()) as {
    access_token: string;
    issued_token_type: string;
    token_type: string;
    expires_in: number;
    next_challenge: string;
  };
}
