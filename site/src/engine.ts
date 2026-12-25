/** Talks to the note engine (the Rust SDK compiled to WebAssembly) in a background thread. */

export interface Keys {
  c0_hex: string;
  holder_pk_hex: string;
  holder_pq_pk_hex: string;
  hw_gate_pk_hex: string;
}

export interface Credentials {
  batch_id: string;
  delegation_vc_hex: string;
  batch_manifest_vc_hex: string;
  pq_enrollment_cert_hex?: string;
}

/** Opaque engine state holding the device's secrets. */
export type EngineState = Record<string, unknown> & { note_cursor: number };

export interface NoteRequest {
  state: EngineState;
  credentials: Credentials;
  audience: string;
  nonce: string;
  bindingHex: string;
}

export interface Note {
  state: EngineState;
  /** Form body to send to the server. */
  body: string;
  number: number;
  fingerprint: string;
  milliseconds: number;
}

export type Job =
  | { kind: "enroll"; notes: number }
  | { kind: "mint"; request: NoteRequest };

let worker: Worker | undefined;
let nextId = 0;
const waiting = new Map<number, { done: (v: never) => void; fail: (e: Error) => void }>();

function run<T>(job: Job): Promise<T> {
  if (!worker) {
    worker = new Worker(new URL("engine-worker.js", import.meta.url), { type: "module" });
    worker.onmessage = ({ data }) => {
      const call = waiting.get(data.id);
      waiting.delete(data.id);
      if (data.error) call?.fail(new Error(data.error));
      else call?.done(data.result as never);
    };
    worker.onerror = () => {
      for (const call of waiting.values()) call.fail(new Error("The note engine could not start in this browser."));
      waiting.clear();
      worker = undefined;
    };
  }
  const id = nextId++;
  return new Promise<T>((done, fail) => {
    waiting.set(id, { done: done as (v: never) => void, fail });
    worker!.postMessage({ id, job });
  });
}

/** Make a new book of notes. The secret behind it never leaves this device. */
export const enroll = (notes: number) => run<{ state: EngineState; keys: Keys }>({ kind: "enroll", notes });

/** Tear off the next note, bound to one challenge and one purpose. */
export const mint = (request: NoteRequest) => run<Note>({ kind: "mint", request });

export const toHex = (bytes: ArrayBuffer | Uint8Array) =>
  Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");

export const fromHex = (hex: string) =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
