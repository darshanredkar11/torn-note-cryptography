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
  torn_note_sdk_free_buffer(ptr: number, len: number, cap: number, status: number): void;
  torn_note_wasm_alloc?(size: number): number;
  torn_note_wasm_dealloc?(ptr: number, size: number): void;
}

export declare class TornNoteWasmError extends Error {
  readonly statusCode: number;
  constructor(message: string, statusCode?: number);
}

export declare class TornNoteWasmBridge {
  constructor(instance: WebAssembly.Instance);
  enrollDevice(seed32: Uint8Array, tMax: number, maxK: number, profile: HashProfile): DeviceState;
  advanceEpoch(
    state: DeviceState,
    opts?: { hwSigningKeyHex?: string; hwEpochTokenHex?: string },
  ): DeviceState;
  mintSinglePassVp(params: {
    state: DeviceState;
    delegationVcHex: string;
    batchManifestVcHex: string;
    batchId: string;
    aud: string;
    routeScope: string;
    nonce: string;
    channelBindingHex: string;
    pqEnrollmentCertHex?: string;
  }): { state: DeviceState; presentation: MintedPresentation };
}

export function loadTornNoteWasm(
  wasmSource: BufferSource | Response,
  imports?: WebAssembly.Imports,
): Promise<TornNoteWasmBridge>;

export function buildRfc8693TokenExchangeBody(params: {
  vpCose: Uint8Array;
  aud: string;
  nonce: string;
  channelBindingHex: string;
  pqcProfile: "plonky3-blake3" | "plonky3-shake256";
  leafContext?: LeafAddressContext;
  hwEpochTokenHex?: string;
  pqProofHex?: string;
}): URLSearchParams;

export function exchangeTokenOverPostBody(params: {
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
}>;
