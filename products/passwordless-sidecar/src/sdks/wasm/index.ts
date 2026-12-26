export type HashProfile = "BLAKE3" | "SHAKE256";

export interface DeviceState {
  readonly epoch_secret_raw: number[];
  readonly c0: number[];
  readonly epoch_t: number;
  readonly t_max: number;
  readonly max_k: number;
  readonly note_cursor: number;
  readonly hash_profile: HashProfile;
  readonly current_checkpoint: string;
  readonly hw_epoch_token: string;
  readonly holder_sk_bytes: number[];
}

export interface LeafAddressContext {
  readonly leaf_addr: number[];
  readonly epoch_t: number;
  readonly leaf_idx: number;
  readonly single_pass_ttl: number;
}

export interface MintedPresentation {
  readonly authorization_vp_cose: Uint8Array;
  readonly tx_digest_hex: string;
  readonly nullifier_hex: string;
  readonly leaf_context: LeafAddressContext;
  readonly pqc_profile: string;
  readonly hw_epoch_token_hex: string;
  /** Present when `pqEnrollmentCertHex` was given to `mintSinglePassVp`. */
  readonly pq_proof_hex?: string;
}

export interface TornNoteWasmExports {
  readonly memory: WebAssembly.Memory;
  torn_note_sdk_enroll_device(
    retPtr: number,
    seedPtr: number,
    seedLen: number,
    tMax: number,
    maxK: number,
    hashProfile: number,
  ): void;
  torn_note_sdk_add_entropy(retPtr: number, ptr: number, len: number): void;
  torn_note_sdk_advance_epoch(retPtr: number, stateJsonPtr: number, stateJsonLen: number): void;
  torn_note_sdk_mint_single_pass_vp(retPtr: number, reqJsonPtr: number, reqJsonLen: number): void;
  torn_note_sdk_build_rfc8693_token_exchange_body(
    retPtr: number,
    reqJsonPtr: number,
    reqJsonLen: number,
  ): void;
  /** The C ABI passes `TornBuffer` by reference, so this takes its address. */
  torn_note_sdk_free_buffer(bufPtr: number): void;
  torn_note_wasm_alloc?(size: number): number;
  torn_note_wasm_dealloc?(ptr: number, size: number): void;
}

export class TornNoteWasmError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number = -1,
  ) {
    super(message);
    this.name = "TornNoteWasmError";
  }
}

interface RawTornBuffer {
  ptr: number;
  len: number;
  cap: number;
  status: number;
}

const TORN_BUFFER_BYTES = 16; // wasm32 C-repr TornBuffer { ptr: u32, len: u32, cap: u32, status: i32 }
const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

/**
 * Instantiated WebAssembly / WASI linear-memory bridge over `torn_note_sdk_core.wasm`.
 */
export class TornNoteWasmBridge {
  private readonly exports: TornNoteWasmExports;

  constructor(instance: WebAssembly.Instance) {
    const exp = instance.exports as unknown as Partial<TornNoteWasmExports>;
    if (
      !exp.memory ||
      typeof exp.torn_note_sdk_enroll_device !== "function" ||
      typeof exp.torn_note_sdk_add_entropy !== "function" ||
      typeof exp.torn_note_sdk_advance_epoch !== "function" ||
      typeof exp.torn_note_sdk_mint_single_pass_vp !== "function" ||
      typeof exp.torn_note_sdk_build_rfc8693_token_exchange_body !== "function" ||
      typeof exp.torn_note_sdk_free_buffer !== "function"
    ) {
      throw new TornNoteWasmError(
        "WASM module is missing required torn_note_sdk_* C-ABI exports; rebuild with sdks/wasm/build_wasm.sh",
      );
    }
    this.exports = exp as TornNoteWasmExports;
    this.addEntropy();
  }

  /**
   * WebAssembly has no random source, and proofs need one to hide the note's secrets. Without it
   * the module refuses to prove.
   */
  private addEntropy(): void {
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const ptr = this.allocBytes(bytes);
    const retPtr = this.allocBytes(new Uint8Array(TORN_BUFFER_BYTES));
    try {
      this.exports.torn_note_sdk_add_entropy(retPtr, ptr, bytes.length);
      this.consumeTornBuffer(retPtr);
    } finally {
      this.freeBytes(retPtr, TORN_BUFFER_BYTES);
      this.freeBytes(ptr, bytes.length);
    }
  }

  private allocBytes(bytes: Uint8Array): number {
    if (typeof this.exports.torn_note_wasm_alloc !== "function" || typeof this.exports.torn_note_wasm_dealloc !== "function") {
      throw new TornNoteWasmError(
        "torn_note_wasm_alloc/dealloc exports required for linear-memory marshaling are not present in this WASM build",
      );
    }
    const ptr = this.exports.torn_note_wasm_alloc(bytes.length);
    new Uint8Array(this.exports.memory.buffer, ptr, bytes.length).set(bytes);
    return ptr;
  }

  private freeBytes(ptr: number, size: number): void {
    if (ptr !== 0 && typeof this.exports.torn_note_wasm_dealloc === "function") {
      this.exports.torn_note_wasm_dealloc(ptr, size);
    }
  }

  private readTornBuffer(retPtr: number): RawTornBuffer {
    const view = new DataView(this.exports.memory.buffer, retPtr, TORN_BUFFER_BYTES);
    return {
      ptr: view.getUint32(0, true),
      len: view.getUint32(4, true),
      cap: view.getUint32(8, true),
      status: view.getInt32(12, true),
    };
  }

  private consumeTornBuffer(retPtr: number): Uint8Array {
    const buf = this.readTornBuffer(retPtr);
    let out: Uint8Array;
    try {
      out =
        buf.ptr !== 0 && buf.len > 0
          ? new Uint8Array(this.exports.memory.buffer, buf.ptr, buf.len).slice()
          : new Uint8Array(0);
    } finally {
      this.exports.torn_note_sdk_free_buffer(retPtr);
    }
    if (buf.status !== 0) {
      const msg = UTF8_DECODER.decode(out);
      throw new TornNoteWasmError(`torn-note-sdk-core error ${buf.status}: ${msg}`, buf.status);
    }
    return out;
  }

  enrollDevice(seed32: Uint8Array, tMax: number, maxK: number, profile: HashProfile): DeviceState {
    if (seed32.length !== 32) {
      throw new TornNoteWasmError("seed must be 32 bytes");
    }
    const seedPtr = this.allocBytes(seed32);
    const retPtr = this.allocBytes(new Uint8Array(TORN_BUFFER_BYTES));
    try {
      this.exports.torn_note_sdk_enroll_device(
        retPtr,
        seedPtr,
        32,
        tMax,
        maxK,
        profile === "SHAKE256" ? 1 : 0,
      );
      const raw = this.consumeTornBuffer(retPtr);
      return JSON.parse(UTF8_DECODER.decode(raw)) as DeviceState;
    } finally {
      this.freeBytes(seedPtr, 32);
      this.freeBytes(retPtr, TORN_BUFFER_BYTES);
    }
  }

  advanceEpoch(
    state: DeviceState,
    opts?: { hwSigningKeyHex?: string; hwEpochTokenHex?: string },
  ): DeviceState {
    const payloadObj =
      opts?.hwSigningKeyHex || opts?.hwEpochTokenHex
        ? {
            state,
            hw_signing_key_hex: opts.hwSigningKeyHex,
            hw_epoch_token_hex: opts.hwEpochTokenHex,
          }
        : state;
    const payload = UTF8_ENCODER.encode(JSON.stringify(payloadObj));
    const inPtr = this.allocBytes(payload);
    const retPtr = this.allocBytes(new Uint8Array(TORN_BUFFER_BYTES));
    try {
      this.exports.torn_note_sdk_advance_epoch(retPtr, inPtr, payload.length);
      const raw = this.consumeTornBuffer(retPtr);
      return JSON.parse(UTF8_DECODER.decode(raw)) as DeviceState;
    } finally {
      this.freeBytes(inPtr, payload.length);
      this.freeBytes(retPtr, TORN_BUFFER_BYTES);
    }
  }

  mintSinglePassVp(params: {
    state: DeviceState;
    delegationVcHex: string;
    batchManifestVcHex: string;
    batchId: string;
    aud: string;
    routeScope: string;
    nonce: string;
    channelBindingHex: string;
    /** `pq_enrollment_cert_hex` returned by `/admin/v1/enroll`. */
    pqEnrollmentCertHex?: string;
  }): { state: DeviceState; presentation: MintedPresentation } {
    const payload = UTF8_ENCODER.encode(
      JSON.stringify({
        state: params.state,
        delegation_vc_hex: params.delegationVcHex,
        batch_manifest_vc_hex: params.batchManifestVcHex,
        batch_id: params.batchId,
        aud: params.aud,
        route_scope: params.routeScope,
        nonce: params.nonce,
        channel_binding_hex: params.channelBindingHex,
        pq_enrollment_cert_hex: params.pqEnrollmentCertHex,
      }),
    );
    const inPtr = this.allocBytes(payload);
    const retPtr = this.allocBytes(new Uint8Array(TORN_BUFFER_BYTES));
    try {
      this.exports.torn_note_sdk_mint_single_pass_vp(retPtr, inPtr, payload.length);
      const raw = this.consumeTornBuffer(retPtr);
      const parsed = JSON.parse(UTF8_DECODER.decode(raw)) as {
        updated_state: DeviceState;
        authorization_vp_hex: string;
        tx_digest_hex: string;
        nullifier_hex: string;
        leaf_context: LeafAddressContext;
        pqc_profile: string;
        hw_epoch_token_hex: string;
        pq_proof_hex?: string;
      };
      const vpBytes = new Uint8Array(parsed.authorization_vp_hex.length / 2);
      for (let i = 0; i < vpBytes.length; i++) {
        vpBytes[i] = Number.parseInt(parsed.authorization_vp_hex.slice(i * 2, i * 2 + 2), 16);
      }
      return {
        state: parsed.updated_state,
        presentation: {
          authorization_vp_cose: vpBytes,
          tx_digest_hex: parsed.tx_digest_hex,
          nullifier_hex: parsed.nullifier_hex,
          leaf_context: parsed.leaf_context,
          pqc_profile: parsed.pqc_profile,
          hw_epoch_token_hex: parsed.hw_epoch_token_hex,
          pq_proof_hex: parsed.pq_proof_hex,
        },
      };
    } finally {
      this.freeBytes(inPtr, payload.length);
      this.freeBytes(retPtr, TORN_BUFFER_BYTES);
    }
  }
}

export async function loadTornNoteWasm(
  wasmSource: BufferSource | Response,
  imports: WebAssembly.Imports = {},
): Promise<TornNoteWasmBridge> {
  const result =
    wasmSource instanceof Response
      ? await WebAssembly.instantiateStreaming(wasmSource, imports)
      : await WebAssembly.instantiate(wasmSource, imports);
  return new TornNoteWasmBridge(result.instance);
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
  hwEpochTokenHex?: string;
  pqProofHex?: string;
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
  if (params.hwEpochTokenHex) {
    form.set("hw_epoch_token", params.hwEpochTokenHex);
  }
  if (params.pqProofHex) {
    const pairs = params.pqProofHex.match(/../g) ?? [];
    form.set("pq_proof", toBase64Url(Uint8Array.from(pairs, (b) => Number.parseInt(b, 16))));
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
  hwEpochTokenHex?: string;
  pqProofHex?: string;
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
