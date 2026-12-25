/** Runs the note engine (Rust, compiled to WebAssembly) off the main thread. */

interface Exports {
  memory: WebAssembly.Memory;
  torn_note_alloc(size: number): number;
  torn_note_free(ptr: number, size: number): void;
  torn_note_call(ptr: number, size: number): bigint;
}

let engine: Promise<Exports> | undefined;

async function load(): Promise<Exports> {
  const response = await fetch(new URL("torn-note.wasm", import.meta.url));
  if (!response.ok) throw new Error("The note engine could not be downloaded.");
  const { instance } = await WebAssembly.instantiate(await response.arrayBuffer(), {});
  return instance.exports as unknown as Exports;
}

async function call(request: unknown): Promise<unknown> {
  engine ??= load();
  engine.catch(() => (engine = undefined));
  const x = await engine;
  const input = new TextEncoder().encode(JSON.stringify(request));
  const at = x.torn_note_alloc(input.length);
  new Uint8Array(x.memory.buffer, at, input.length).set(input);
  // The reply's address is in the high 32 bits, its length in the low ones.
  const reply = BigInt.asUintN(64, x.torn_note_call(at, input.length));
  x.torn_note_free(at, input.length);
  const [out, size] = [Number(reply >> 32n), Number(reply & 0xffffffffn)];
  const text = new TextDecoder().decode(new Uint8Array(x.memory.buffer, out, size));
  x.torn_note_free(out, size);
  const { ok, error } = JSON.parse(text);
  if (error) throw new Error(error);
  return ok;
}

self.onmessage = async ({ data }: MessageEvent<{ id: number; request: unknown }>) => {
  try {
    self.postMessage({ id: data.id, result: await call(data.request) });
  } catch (e) {
    self.postMessage({ id: data.id, error: e instanceof Error ? e.message : String(e) });
  }
};
