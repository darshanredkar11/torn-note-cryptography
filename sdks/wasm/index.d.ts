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

export interface MintedPresentation {
  readonly authorization_vp_cose: Uint8Array;
  readonly tx_digest_hex: string;
  readonly nullifier_hex: string;
  readonly leaf_context: LeafAddressContext;
  readonly pqc_profile: string;
}

export interface TornNoteNativeBridge {
  enrollDevice(seedHex: string, tMax: number, maxK: number, profile: HashProfile): DeviceState;
  advanceEpoch(state: DeviceState): DeviceState;
  mintSinglePassVp(params: {
    state: DeviceState;
    delegationVcHex: string;
    batchManifestVcHex: string;
    batchId: string;
    aud: string;
    routeScope: string;
    nonce: string;
    channelBindingHex: string;
  }): { state: DeviceState; presentation: MintedPresentation };
}

export function buildRfc8693TokenExchangeBody(params: {
  vpCose: Uint8Array;
  aud: string;
  nonce: string;
  channelBindingHex: string;
  pqcProfile: "plonky3-blake3" | "plonky3-shake256";
  leafContext?: LeafAddressContext;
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
}): Promise<{
  access_token: string;
  issued_token_type: string;
  token_type: string;
  expires_in: number;
  next_challenge: string;
}>;
