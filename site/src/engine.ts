/** Notes torn in two. The engine runs in a background thread; see `engine-worker.ts`. */

export interface Shape {
  epochs: number;
  notes_per_epoch: number;
}

/** The device's half of a book. Holds its secret, so it only ever goes to the vault. */
export interface DeviceBook {
  root: string;
  epoch: number;
  next_number: number;
  shape: Shape;
}

export interface Offer {
  pk_seed: string;
  shape: Shape;
  half_a: string;
}

export interface Acceptance {
  half_b: string;
  root: string;
}

/** What a note is spent on. Changing any of the four makes the note useless. */
export interface Anchors {
  audience: string;
  nonce: string;
  channel_binding: string;
  action: string;
}

/** The server's half of a book. Only a page without a server ever holds one. */
export type ServerBook = object;

let worker: Worker | undefined;
let nextId = 0;
const waiting = new Map<number, { done: (v: never) => void; fail: (e: Error) => void }>();

function call<T>(request: { op: string; [field: string]: unknown }): Promise<T> {
  if (!worker) {
    worker = new Worker(new URL("engine-worker.js", import.meta.url), { type: "module" });
    worker.onmessage = ({ data }) => {
      const run = waiting.get(data.id);
      waiting.delete(data.id);
      if (data.error) run?.fail(new Error(data.error));
      else run?.done(data.result as never);
    };
    worker.onerror = () => {
      for (const run of waiting.values()) run.fail(new Error("The note engine could not start in this browser."));
      waiting.clear();
      worker = undefined;
    };
  }
  const id = nextId++;
  return new Promise<T>((done, fail) => {
    waiting.set(id, { done: done as (v: never) => void, fail });
    worker!.postMessage({ id, request });
  });
}

export const randomHex = (bytes: number) => toHex(crypto.getRandomValues(new Uint8Array(bytes)));

/** Make this device's halves of a new book. The secret behind them never leaves the device. */
export const offerBook = (shape: Shape) =>
  call<{ book: DeviceBook; offer: Offer }>({ op: "offer", secret: randomHex(32), pk_seed: randomHex(32), shape });

/** Join the server's halves to ours, checking that it committed to the same notes. */
export const acceptBook = async (book: DeviceBook, answer: Acceptance) =>
  (await call<{ book: DeviceBook }>({ op: "accept", book, answer })).book;

/** Sign with the next Half A. Save the returned book before the note leaves the device. */
export const tear = (book: DeviceBook, epoch: number, anchors: Anchors) =>
  call<{ book: DeviceBook; note_hex: string; number: number }>({ op: "tear", book, epoch, anchors });

export const serverAccept = (offer: Offer) =>
  call<{ book: ServerBook; answer: Acceptance }>({ op: "server_accept", secret: randomHex(32), offer });

export const serverSpend = (book: ServerBook, epoch: number, note_hex: string, anchors: Anchors) =>
  call<{ book: ServerBook; accepted: boolean }>({ op: "server_spend", book, epoch, note_hex, anchors });

export const serverDestroy = async (book: ServerBook) =>
  (await call<{ book: ServerBook }>({ op: "server_destroy", book })).book;

export const toHex = (bytes: ArrayBuffer | Uint8Array) =>
  Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");

export const fromHex = (hex: string) =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
