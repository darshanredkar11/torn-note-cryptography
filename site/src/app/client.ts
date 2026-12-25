/** Everything the screens can do, in terms of the server's API, passkeys and this device's notes. */

import { enroll, fromHex, mint, toHex } from "../engine";
import { createPasskey, type ServerOptions, usePasskey } from "./passkeys";
import * as preview from "./preview";
import * as vault from "./vault";

export interface Passkey {
  id: string;
  name: string;
  created_at: number;
  last_used_at: number | null;
}
export interface Device extends Passkey {
  current: boolean;
  notes_left: number;
  expires_at: number;
}
export interface Me {
  username: string;
  method: "passkey" | "totp" | "recovery";
  fresh: boolean;
  expires_at: number;
  passkeys: Passkey[];
  devices: Device[];
  totp: boolean;
  recovery_left: number;
}
export interface Approval {
  id: string;
  payee: string;
  amount_minor: number;
  memo: string;
  status: "waiting" | "approved" | "refused" | "expired";
  created_at: number;
}
export interface ActivityEntry {
  at: number;
  kind: string;
  detail: string;
}

export class ApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

/** True when this copy of the site has no server behind it, as on a static host. */
export let isPreview = false;

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  if (isPreview) return preview.request(method, path, body) as Promise<T>;
  let response: Response;
  try {
    response = await fetch(`api/${path}`, {
      method,
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError("offline", "Can't reach the server. Check your connection and try again.");
  }
  const json = await response.json().catch(() => undefined);
  // A static host answers 404 with a page. Anything else is a real server that is starting or in trouble.
  if (json === undefined)
    throw new ApiError(response.status === 404 ? "no_server" : "offline", "The server isn't ready yet. Try again in a minute.");
  if (!response.ok) throw new ApiError(json.error, json.message);
  return json as T;
}

const post = <T = { ok: true }>(path: string, body: unknown = {}) => request<T>("POST", path, body);

const makePasskey = (options: ServerOptions) => (isPreview ? preview.passkey("create") : createPasskey(options));
const checkPasskey = (options: ServerOptions) => (isPreview ? preview.passkey("get") : usePasskey(options));

interface Ceremony {
  flow: string;
  options: ServerOptions;
}

export async function register(username: string) {
  const { flow, options } = await post<Ceremony>("register/start", { username });
  await post("register/finish", { flow, credential: await makePasskey(options) });
}

export async function signIn() {
  const { flow, options } = await post<Ceremony>("login/start");
  await post("login/finish", { flow, credential: (await checkPasskey(options)).credential });
}

export const signInWithCode = (kind: "totp" | "recovery", username: string, code: string) =>
  post(`backup/${kind}`, { username, code });

async function confirmItsYou() {
  const { flow, options } = await post<Ceremony>("reauth/start");
  await post("reauth/finish", { flow, credential: (await checkPasskey(options)).credential });
}

/** Run a protected action, asking for the passkey first if the last check was too long ago. */
export async function confirmed<T>(action: () => Promise<T>): Promise<T> {
  try {
    return await action();
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== "fresh_passkey_required") throw e;
    await confirmItsYou();
    return action();
  }
}

export async function addPasskey() {
  const { flow, options } = await confirmed(() => post<Ceremony>("passkeys/start"));
  await post("passkeys/finish", { flow, credential: await makePasskey(options) });
}

export const removePasskey = (id: string) => confirmed(() => request("DELETE", `passkeys/${id}`));
export const removeDevice = (id: string) => confirmed(() => request("DELETE", `devices/${id}`));
export const startTotp = () => confirmed(() => post<{ secret: string; uri: string; qr_svg: string }>("totp/start"));
export const confirmTotp = (code: string) => confirmed(() => post("totp/confirm", { code }));
export const removeTotp = () => confirmed(() => post("totp/remove"));
export const makeRecoveryCodes = () => confirmed(() => post<{ codes: string[] }>("recovery-codes"));
export const activity = async () => (await request<{ activity: ActivityEntry[] }>("GET", "activity")).activity;
export const approvals = async () => (await request<{ approvals: Approval[] }>("GET", "approvals")).approvals;

export async function removeAccount() {
  await confirmed(() => post("account/remove"));
  await vault.erase();
}

export async function signOut(everywhere = false) {
  await post("logout", { everywhere });
  await vault.erase();
}

// This device's notes

/** Replace this device's book when fewer notes than this are left. */
export const LOW_NOTES = 32;
const RENEW_EARLY_MS = 3 * 24 * 3600 * 1000;
const BOOK_NOTES = 256;

/** Make a new book on this device and have the server certify it. */
export const trustDevice = (owner: string) =>
  confirmed(() =>
    vault.exclusive(async () => {
      const { state, keys } = await enroll(BOOK_NOTES);
      const credentials = await post<vault.Book["credentials"]>("notes/enroll", keys);
      await vault.save({ id: keys.c0_hex, owner, state, credentials });
    }),
  );

type Purpose = "renew" | "approve";

/** Tear off a note. The book is saved first, so a note can be lost but never made twice. */
async function tearOff(purpose: Purpose, bindingHex?: string): Promise<string> {
  const book = await vault.read();
  if (!book) throw new ApiError("no_book", "This device has no notes yet.");
  const challenge = await post<{ nonce: string; binding_hex: string }>("notes/challenge", { purpose, binding_hex: bindingHex });
  const note = await mint({
    state: book.state,
    credentials: book.credentials,
    audience: `app:${purpose}`,
    nonce: challenge.nonce,
    bindingHex: challenge.binding_hex,
  });
  await vault.save({ ...book, state: note.state });
  return note.body;
}

const renew = () => vault.exclusive(async () => post("session/renew", { note: await tearOff("renew") }));

/** The signed-in account, or `undefined`. Quietly renews an ended session if this device can. */
export async function me(): Promise<Me | undefined> {
  try {
    return await request<Me>("GET", "me");
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    if (!isPreview && (e.code === "no_server" || (e.code === "offline" && preview.usedBefore()))) {
      isPreview = true;
      return me();
    }
    if (e.code === "session_expired" && (await vault.read())) {
      try {
        await renew();
        return await request<Me>("GET", "me");
      } catch {
        return undefined;
      }
    }
    if (e.code === "signed_out" || e.code === "session_expired") return undefined;
    throw e;
  }
}

/** Renew shortly before the session ends, so an open app stays signed in. */
export async function keepAlive(current: Me): Promise<void> {
  if (current.method !== "passkey" || current.expires_at - Date.now() > 3 * 60_000) return;
  if ((await vault.read())?.owner === current.username) await renew();
}

/**
 * After signing in, make sure this device holds a usable book for this account.
 * Returns true if anything changed.
 */
export async function settleDevice(current: Me): Promise<boolean> {
  if (current.method !== "passkey") return false;
  const book = await vault.read();
  const known = book?.owner === current.username ? current.devices.find((d) => d.id === book.id) : undefined;
  const good = known && known.notes_left >= LOW_NOTES && known.expires_at - Date.now() > RENEW_EARLY_MS;
  if (good && known.current) return false;
  if (good) await renew();
  else if (current.fresh) await trustDevice(current.username);
  else return false;
  return true;
}

export interface Draft {
  id: string;
  flow: string;
  options: ServerOptions;
  payee: string;
  amount_minor: number;
  memo: string;
}

export const startApproval = (payee: string, amountMinor: number, memo: string) =>
  post<Draft>("approvals/start", { payee, amount_minor: amountMinor, memo });

const sha256 = async (data: BufferSource) => new Uint8Array(await crypto.subtle.digest("SHA-256", data));

/**
 * Approve exactly what is on screen: the passkey check, the details shown and one note are hashed
 * together, so none of them can be swapped for another.
 */
export async function approve(shown: Draft) {
  const { credential, authenticatorData, clientDataJSON } = await checkPasskey(shown.options);
  const text = new TextEncoder();
  const action = ["torn-note-app/v1/action", shown.id, shown.payee, shown.amount_minor, shown.memo].join("\n");
  const parts = [
    text.encode("torn-note-app/v1/approve\0"),
    await sha256(authenticatorData),
    await sha256(clientDataJSON),
    await sha256(text.encode(action)),
  ];
  const binding = await sha256(await new Blob(parts).arrayBuffer());
  await vault.exclusive(async () => {
    const note = await tearOff("approve", toHex(binding));
    await post("approvals/finish", { flow: shown.flow, credential, note });
  });
}

/** This device's next note, for drawing on screen. */
export async function nextNote(): Promise<{ number: number; art: string } | undefined> {
  const book = await vault.read();
  if (!book) return undefined;
  const number = book.state.note_cursor;
  return { number, art: toHex(await sha256(fromHex(book.id + number.toString(16).padStart(8, "0")))) };
}
