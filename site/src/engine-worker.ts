import type { EngineState, Job, Note } from "./engine";

interface Exports {
  memory: WebAssembly.Memory;
  torn_note_wasm_alloc(size: number): number;
  torn_note_wasm_dealloc(ptr: number, size: number): void;
  torn_note_sdk_free_buffer(buffer: number): void;
}
type EngineCall = (out: number, input: number, length: number) => void;

const BUFFER_BYTES = 16; // { pointer, length, capacity, status }, four bytes each
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const hex = (bytes: ArrayLike<number>) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

let engine: Promise<Exports> | undefined;

async function load(): Promise<Exports> {
  const response = await fetch(new URL("torn-note.wasm", import.meta.url));
  if (!response.ok) throw new Error("The note engine could not be downloaded.");
  const { instance } = await WebAssembly.instantiate(await response.arrayBuffer(), {});
  return instance.exports as unknown as Exports;
}

async function call(name: string, request: unknown): Promise<string> {
  engine ??= load();
  engine.catch(() => (engine = undefined));
  const x = await engine;
  const input = encoder.encode(JSON.stringify(request));
  const inputPtr = x.torn_note_wasm_alloc(input.length);
  const outPtr = x.torn_note_wasm_alloc(BUFFER_BYTES);
  try {
    new Uint8Array(x.memory.buffer, inputPtr, input.length).set(input);
    (x as unknown as Record<string, EngineCall>)[name](outPtr, inputPtr, input.length);
    const out = new DataView(x.memory.buffer, outPtr, BUFFER_BYTES);
    const text = decoder.decode(new Uint8Array(x.memory.buffer, out.getUint32(0, true), out.getUint32(4, true)));
    const status = out.getInt32(12, true);
    x.torn_note_sdk_free_buffer(outPtr);
    if (status !== 0) throw new Error(`Note engine: ${text}`);
    return text;
  } finally {
    x.torn_note_wasm_dealloc(inputPtr, input.length);
    x.torn_note_wasm_dealloc(outPtr, BUFFER_BYTES);
  }
}

async function enroll(notes: number) {
  const out = JSON.parse(
    await call("torn_note_sdk_enroll_device_with_hw_gate", {
      seed_hex: hex(crypto.getRandomValues(new Uint8Array(32))),
      t_max: 1,
      max_k: notes,
      hash_profile: 0,
    }),
  );
  return {
    state: out.state as EngineState,
    keys: {
      c0_hex: hex(out.state.c0),
      holder_pk_hex: out.holder_pk_hex,
      holder_pq_pk_hex: out.holder_pq_pk_hex,
      hw_gate_pk_hex: out.hw_verifying_key_hex,
    },
  };
}

async function mint({ state, credentials, audience, nonce, bindingHex }: Extract<Job, { kind: "mint" }>["request"]): Promise<Note> {
  const started = performance.now();
  const shared = { aud: audience, nonce, channel_binding_hex: bindingHex };
  const minted = JSON.parse(
    await call("torn_note_sdk_mint_single_pass_vp", {
      ...shared,
      state,
      route_scope: "/v1/oauth/token",
      ...credentials,
    }),
  );
  const body = await call("torn_note_sdk_build_rfc8693_token_exchange_body", {
    ...shared,
    vp_cose_hex: minted.authorization_vp_hex,
    pqc_profile: minted.pqc_profile,
    leaf_context: minted.leaf_context,
    hw_epoch_token_hex: minted.hw_epoch_token_hex,
    pq_proof_hex: minted.pq_proof_hex,
  });
  return {
    state: minted.updated_state,
    body,
    number: minted.leaf_context.leaf_idx,
    fingerprint: minted.nullifier_hex,
    milliseconds: performance.now() - started,
  };
}

self.onmessage = async ({ data }: MessageEvent<{ id: number; job: Job }>) => {
  const { id, job } = data;
  try {
    const result = job.kind === "enroll" ? await enroll(job.notes) : await mint(job.request);
    self.postMessage({ id, result });
  } catch (e) {
    self.postMessage({ id, error: e instanceof Error ? e.message : String(e) });
  }
};
