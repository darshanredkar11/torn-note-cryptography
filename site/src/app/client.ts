/** Everything the screens can do, in terms of the server's API, passkeys and this device's notes. */

import { type Acceptance, acceptBook, fromHex, offerBook, type Shape, tear, toHex } from "../engine";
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
  /** "new" has shown a passkey, but no trusted device has let it in yet. */
  method: "passkey" | "totp" | "recovery" | "new";
  fresh: boolean;
  expires_at: number;
  passkeys: Passkey[];
  devices: Device[];
  totp: boolean;
  recovery_left: number;
}
/** A new device waiting to be let in. */
export interface Join {
  id: string;
  device: string;
  created_at: number;
}
export interface Approval {
  id: string;
  payee: string;
  amount_minor: number;
  memo: string;
  status: "waiting" | "approved" | "refused" | "expired" | "blocked";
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
  // A static host answers with a page, as "not found" or as its home page. Anything else is a real
  // server that is starting or in trouble.
  if (json === undefined)
    throw new ApiError(response.status === 404 || response.ok ? "no_server" : "offline", "The server isn't ready yet. Try again in a minute.");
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
  const { waiting } = await post<{ waiting?: boolean }>("login/finish", { flow, credential: (await checkPasskey(options)).credential });
  if (!waiting) return;
  // A trusted device shows that it is one by tearing a note. Without a good one, it waits to be let in.
  try {
    if (await vault.read()) await vault.exclusive(async () => post("session/known", await tearOff("renew")));
  } catch (e) {
    if (e instanceof ApiError && e.code === "offline") throw e;
  }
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
/** The server destroys its halves of that device's notes, so the ones on it are worth nothing. */
export const reportStolen = (id: string) => confirmed(() => post(`devices/${id}/stolen`));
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

/** This device stays trusted, so it can sign in again, unless it is told to forget. */
export async function signOut({ everywhere = false, forget = false } = {}) {
  // Behind the lock, so that a book still being made is finished first and this device can come back.
  await confirmed(() => vault.exclusive(() => post("logout", { everywhere, forget })));
  if (forget) await vault.erase();
}

// Letting a new device in

/** On the new device: the number to type into a trusted one. */
export const waitToJoin = async () => (await post<{ code: string }>("joins/start")).code;
export const joinWithRecoveryCode = (code: string) => post("joins/recovery", { code });
/** On a trusted device: who is waiting. */
export const joins = async () => (await request<{ joins: Join[] }>("GET", "joins")).joins;
export const refuseJoin = (id: string) => post("joins/refuse", { id });

/** Three things let a device in: your passkey, this device's note, and the number on the new screen. */
export async function approveJoin(join: Join, code: string) {
  await haveNote();
  const { flow, options } = await post<Ceremony>("joins/approve/start", { id: join.id });
  const { credential, passkeyHex } = await passkeyFor(options);
  const action = await textHash(["torn-note-app/v1/join", join.id, join.device, code].join("\n"));
  await vault.exclusive(async () => {
    const note = await tearOff("join", passkeyHex, action);
    await post("joins/approve/finish", { flow, credential, note });
  });
}

// This device's notes

/** Thirty days of 32 notes. The server insists on this size. */
const SHAPE: Shape = { epochs: 30, notes_per_epoch: 32 };
/** Replace this device's book at sign-in when fewer notes than this are left for the day. */
export const LOW_NOTES = 4;
const RENEW_EARLY_MS = 3 * 24 * 3600 * 1000;

/** Make a new book: this device's halves here, the server's halves there. */
export const trustDevice = (owner: string) =>
  confirmed(() =>
    vault.exclusive(async () => {
      const { book, offer } = await offerBook(SHAPE);
      const state = await acceptBook(book, await post<Acceptance>("notes/enroll", offer));
      await vault.save({ id: state.root, owner, state });
    }),
  );

type Purpose = "renew" | "approve" | "join" | "book";
interface Challenge {
  nonce: string;
  epoch: number;
  session_binding_hex: string;
}

const challenge = (purpose: Purpose, book: string) => post<Challenge>("notes/challenge", { purpose, book });

/** Tear off a note. The book is saved first, so a note can be lost but no half ever signs twice. */
async function tearOff(purpose: Purpose, passkeyHex?: string, actionHex = "0".repeat(64)) {
  const book = await vault.read();
  if (!book) throw new ApiError("no_book", "This device has no notes yet.");
  const { nonce, epoch, session_binding_hex } = await challenge(purpose, book.id);
  const torn = await tear(book.state, epoch, {
    audience: `app:${purpose}`,
    nonce,
    channel_binding: passkeyHex ?? session_binding_hex,
    action: actionHex,
  });
  await vault.save({ ...book, state: torn.book });
  return { book: book.id, nonce, note_hex: torn.note_hex };
}

/**
 * Have one of the last notes of this book sign for the next book, so that a trusted device never runs
 * out and has to be let in again.
 */
async function turnBook() {
  await vault.exclusive(async () => {
    const old = await vault.read();
    if (!old || (old.state.next_number <= SHAPE.notes_per_epoch - LOW_NOTES && old.state.epoch < SHAPE.epochs - 2)) return;
    const { book, offer } = await offerBook(SHAPE);
    const text = new TextEncoder();
    const parts = [text.encode("torn-note-app/v1/book\0"), fromHex(offer.pk_seed), fromHex(offer.half_a)];
    const digest = toHex(await sha256(await new Blob(parts).arrayBuffer()));
    const state = await acceptBook(book, await post<Acceptance>("notes/enroll", { ...offer, note: await tearOff("book", undefined, digest) }));
    await vault.save({ id: state.root, owner: old.owner, state });
  });
}

/** Get a new book if this one has no note left for today, so an approval never fails halfway. */
async function haveNote() {
  const book = await vault.read();
  if (!book) throw new ApiError("no_book", "This device has no notes yet.");
  const { epoch } = await challenge("approve", book.id);
  const { state } = book;
  const spentToday = epoch === state.epoch ? state.next_number > SHAPE.notes_per_epoch : epoch > SHAPE.epochs;
  if (spentToday) await trustDevice(book.owner);
}

async function renew() {
  await vault.exclusive(async () => post("session/renew", await tearOff("renew")));
  await turnBook().catch(() => {});
}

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

const textHash = async (text: string) => toHex(await sha256(new TextEncoder().encode(text)));

/** Ask for the passkey, and hash its answer the way a note names it. */
async function passkeyFor(options: ServerOptions) {
  const { credential, authenticatorData, clientDataJSON } = await checkPasskey(options);
  const parts = [new TextEncoder().encode("torn-note-app/v2/passkey\0"), await sha256(authenticatorData), await sha256(clientDataJSON)];
  return { credential, passkeyHex: toHex(await sha256(await new Blob(parts).arrayBuffer())) };
}

/**
 * Approve exactly what is on screen. Three keys sign it: your passkey, this device's half of a note,
 * and the server's half. The note names the passkey answer and the details shown, so none of them
 * can be swapped for another.
 */
export async function approve(shown: Draft) {
  await haveNote();
  const { credential, passkeyHex } = await passkeyFor(shown.options);
  const action = await textHash(["torn-note-app/v1/action", shown.id, shown.payee, shown.amount_minor, shown.memo].join("\n"));
  await vault.exclusive(async () => {
    const note = await tearOff("approve", passkeyHex, action);
    await post("approvals/finish", { flow: shown.flow, credential, note });
  });
}

/** This device's next note, for drawing on screen. */
export async function nextNote(): Promise<{ number: number; art: string } | undefined> {
  const book = await vault.read();
  if (!book) return undefined;
  const number = (book.state.epoch - 1) * SHAPE.notes_per_epoch + book.state.next_number;
  return { number, art: toHex(await sha256(fromHex(book.id + number.toString(16).padStart(8, "0")))) };
}
