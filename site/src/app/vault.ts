/**
 * Keeps this device's halves of its notes in IndexedDB, encrypted with a key the browser will use but
 * never reveal. That stops the book from being copied out of the browser's files. It does not stop
 * hostile code running inside this page, which is why the site loads no third-party scripts.
 */

import type { DeviceBook } from "../engine";

export interface Book {
  id: string;
  owner: string;
  state: DeviceBook;
}

const NAME = "torn-note";
const STORE = "vault";

function open(): Promise<IDBDatabase> {
  return new Promise((done, fail) => {
    const request = indexedDB.open(NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => done(request.result);
    request.onerror = () => fail(request.error);
  });
}

async function store<T>(mode: IDBTransactionMode, work: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((done, fail) => {
      const tx = db.transaction(STORE, mode);
      const request = work(tx.objectStore(STORE));
      tx.oncomplete = () => done(request.result);
      tx.onerror = tx.onabort = () => fail(tx.error);
    });
  } finally {
    db.close();
  }
}

async function key(): Promise<CryptoKey> {
  const saved = await store<CryptoKey | undefined>("readonly", (s) => s.get("key"));
  if (saved) return saved;
  const fresh = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  await store("readwrite", (s) => s.put(fresh, "key"));
  return fresh;
}

export async function save(book: Book): Promise<void> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = new TextEncoder().encode(JSON.stringify(book));
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await key(), plain);
  await store("readwrite", (s) => s.put({ iv, sealed }, "book"));
}

export async function read(): Promise<Book | undefined> {
  const saved = await store<{ iv: Uint8Array<ArrayBuffer>; sealed: ArrayBuffer } | undefined>("readonly", (s) => s.get("book"));
  if (!saved) return undefined;
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: saved.iv }, await key(), saved.sealed);
    const book: Book = JSON.parse(new TextDecoder().decode(plain));
    if (!book.state.root) throw new Error("made before notes had two halves");
    return book;
  } catch {
    await erase();
    return undefined;
  }
}

export const erase = () => store("readwrite", (s) => s.clear());

/** One tab at a time, so two tabs never tear off the same note. */
export const exclusive = <T>(work: () => Promise<T>): Promise<T> =>
  navigator.locks ? (navigator.locks.request(NAME, work) as Promise<T>) : work();
