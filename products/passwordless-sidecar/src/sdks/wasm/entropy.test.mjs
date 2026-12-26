// The browser module must refuse to prove without randomness, and work through the wrapper.
//   node --test entropy.test.mjs   (WASM and WRAPPER name the built module and bundled index.ts)
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const wasm = new WebAssembly.Module(readFileSync(process.env.WASM));
const { TornNoteWasmBridge } = await import(pathToFileURL(resolve(process.env.WRAPPER)).href);
const seed = new Uint8Array(32).fill(7);

test("no randomness, no proof", () => {
  const { exports: e } = new WebAssembly.Instance(wasm, {});
  const put = (bytes) => {
    const ptr = e.torn_note_wasm_alloc(bytes.length);
    new Uint8Array(e.memory.buffer, ptr, bytes.length).set(bytes);
    return ptr;
  };
  const ret = put(new Uint8Array(16));
  e.torn_note_sdk_enroll_device(ret, put(seed), 32, 365, 16, 0);
  const [ptr, len, , status] = new Int32Array(e.memory.buffer.slice(ret, ret + 16));
  assert.notEqual(status, 0);
  assert.match(new TextDecoder().decode(new Uint8Array(e.memory.buffer, ptr, len)), /randomness/);
});

test("the wrapper supplies it, and two proofs of one step differ", () => {
  const enroll = () =>
    new TornNoteWasmBridge(new WebAssembly.Instance(wasm, {})).enrollDevice(seed, 365, 16, "BLAKE3");
  const [a, b] = [enroll(), enroll()];
  assert.deepEqual(a.c0, b.c0);
  assert.notDeepEqual(a.current_checkpoint, b.current_checkpoint);
});
