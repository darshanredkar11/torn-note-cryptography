/**
 * Stands in for the server when the site is on a static host, so the app can be tried anywhere.
 * The account is kept in this browser only, and so are both halves of its notes. Passkey prompts are
 * pretend; the halves really sign, and really are destroyed.
 */

import { type Offer, randomHex as random, type ServerBook, serverAccept, serverSpend, toHex } from "../engine";
import { ApiError, type Approval, type ActivityEntry, type Device, type Join, type Me, type Passkey } from "./client";
import type { Assertion } from "./passkeys";

const DAY = 24 * 3600 * 1000;

interface Saved {
  account?: { username: string; passkeys: Passkey[]; devices: Device[]; totp: boolean; codes: string[] };
  method?: Me["method"];
  approvals: Approval[];
  activity: ActivityEntry[];
  /** A made-up new device, waiting to be let in. */
  join?: Join;
  /** The server's half of this device's book. */
  halves?: ServerBook;
}

const KEY = "torn-note-demo-2";
const stored = () => {
  try {
    return localStorage.getItem(KEY);
  } catch {
    return null; // Storage is blocked, so the demo lasts until the page closes.
  }
};
const load = (): Saved => JSON.parse(stored() ?? '{"approvals":[],"activity":[]}');
const save = () => {
  try {
    localStorage.setItem(KEY, JSON.stringify({ account, method, approvals, activity: activity.slice(0, 100), halves, join }));
  } catch {}
};

/** Whether this copy of the site has run without a server before, so it can also start offline. */
export const usedBefore = () => stored() !== null;

let { account, method, approvals, activity, halves, join } = load();
let pendingName = "";

const log = (kind: string, detail = "") => activity.unshift({ at: Date.now(), kind, detail });

let prompt: ((kind: "create" | "get") => Promise<boolean>) | undefined;
export const onPasskeyPrompt = (show: typeof prompt) => (prompt = show);

export async function passkey(kind: "create" | "get"): Promise<Assertion> {
  if (!(await prompt?.(kind))) throw new Error("The passkey request was closed. Try again when you're ready.");
  const bytes = crypto.getRandomValues(new Uint8Array(37)).buffer;
  lastPasskey = bytes;
  return { credential: {}, authenticatorData: bytes, clientDataJSON: bytes };
}

const ZEROS = "0".repeat(64);
let lastPasskey: ArrayBuffer | undefined;

/** SHA-256 of some text, followed by the pretend passkey answer hashed the way the server does it. */
async function hash(text: string, passkey?: ArrayBuffer): Promise<string> {
  const sha = (data: BufferSource) => crypto.subtle.digest("SHA-256", data);
  const once = passkey && (await sha(passkey));
  return toHex(await sha(await new Blob([text, ...(once ? [once, once] : [])]).arrayBuffer()));
}

interface Torn {
  nonce: string;
  note_hex: string;
}

const epoch = (device: Device) => 1 + Math.floor((Date.now() - device.created_at) / DAY);

/** Only the approval's own checks are pretend here; the two halves are not. */
async function spend(purpose: string, { nonce, note_hex }: Torn, anchors: { channel_binding: string; action: string }) {
  const device = account!.devices.find((d) => d.current);
  const refused = new ApiError("note_refused", "This device's note was not accepted.");
  if (!device || !halves) throw refused;
  const result = await serverSpend(halves, epoch(device), note_hex, { audience: `app:${purpose}`, nonce, ...anchors });
  if (!result.accepted) throw refused;
  halves = result.book;
  device.notes_left -= 1;
  device.last_used_at = Date.now();
}

const newKey = (name: string): Passkey => ({ id: random(8), name, created_at: Date.now(), last_used_at: null });
const THIS = "This device (demo)";
/** The number a real new device would show on its own screen. */
const JOIN_NUMBER = "4821";

// biome-ignore lint: request bodies are checked by the real server
const routes: Record<string, (body: any) => unknown> = {
  "POST register/start": ({ username }) => {
    const clean = String(username).trim().toLowerCase();
    if (!/^[a-z0-9._-]{3,32}$/.test(clean))
      throw new ApiError("invalid_username", "Use 3 to 32 letters, numbers, dots, dashes or underscores.");
    pendingName = clean;
    return { flow: "", options: {} };
  },
  "POST register/finish": () => {
    // A second device, so there is one to report stolen.
    const other = { ...newKey("Phone left on a train (sample)"), current: false, notes_left: 32, expires_at: Date.now() + 30 * DAY };
    account = { username: pendingName, passkeys: [newKey(THIS)], devices: [other], totp: false, codes: [] };
    [approvals, activity] = [[], []];
    join = { id: random(12), device: `Sample tablet showing the number ${JOIN_NUMBER}`, created_at: Date.now() };
    method = "passkey";
    log("account_created", THIS);
  },
  "GET joins": () => ({ joins: join && account?.devices.some((d) => d.current) ? [join] : [] }),
  "POST joins/refuse": () => {
    log("device_refused", join!.device);
    join = undefined;
  },
  "POST joins/approve/finish": async ({ note }) => {
    const [channel_binding, action] = await Promise.all([
      hash("torn-note-app/v2/passkey\0", lastPasskey!),
      hash(["torn-note-app/v1/join", join!.id, join!.device, JOIN_NUMBER].join("\n")),
    ]);
    await spend("join", note, { channel_binding, action }).catch(() => {
      throw new ApiError("wrong_number", "That isn't the number on the new device. Check it and try again.");
    });
    account!.devices.push({ ...newKey(join!.device), current: false, notes_left: 32, expires_at: Date.now() + 30 * DAY });
    log("device_approved", join!.device);
    join = undefined;
  },
  "POST login/finish": () => {
    if (!account) throw new ApiError("unknown_passkey", "This demo has no account yet. Create one first.");
    method = "passkey";
    log("signed_in", `Passkey, ${THIS}`);
  },
  "POST backup/totp": ({ username, code }) => {
    if (!account?.totp || account.username !== username.trim().toLowerCase() || !/^\d{6}$/.test(code.replace(/\s/g, "")))
      throw new ApiError("wrong_code", "That username and code don't match.");
    method = "totp";
    log("signed_in", `Authenticator code, ${THIS}`);
  },
  "POST backup/recovery": ({ username, code }) => {
    const at = account?.username === username.trim().toLowerCase() ? account!.codes.indexOf(code.trim().toUpperCase()) : -1;
    if (at < 0) throw new ApiError("wrong_code", "That username and code don't match.");
    account!.codes.splice(at, 1);
    method = "recovery";
    log("recovery_code_used", THIS);
  },
  "POST passkeys/finish": () => {
    account!.passkeys.push(newKey(THIS));
    method = "passkey";
    log("passkey_added", THIS);
  },
  "POST totp/start": () => ({ secret: "PREVIEWONLYPREVIEWONLYPREVIEWONL", uri: "", qr_svg: "" }),
  "POST totp/confirm": ({ code }) => {
    if (!/^\d{6}$/.test(code.replace(/\s/g, ""))) throw new ApiError("wrong_code", "Enter any six digits in this demo.");
    account!.totp = true;
    log("totp_on");
  },
  "POST totp/remove": () => {
    account!.totp = false;
    log("totp_off");
  },
  "POST recovery-codes": () => {
    account!.codes = Array.from({ length: 10 }, () => random(8).toUpperCase().match(/.{4}/g)!.join("-"));
    log("recovery_codes_made");
    return { codes: account!.codes };
  },
  "POST notes/enroll": async (offer: Offer) => {
    const { book, answer } = await serverAccept(offer);
    halves = book;
    account!.devices = account!.devices.filter((d) => !d.current);
    account!.devices.push({ ...newKey(THIS), id: answer.root, current: true, notes_left: 32, expires_at: Date.now() + 30 * DAY });
    log("device_trusted", THIS);
    return answer;
  },
  "POST notes/challenge": () => {
    const device = account!.devices.find((d) => d.current);
    if (!device) throw new ApiError("note_refused", "This device's note was not accepted.");
    return { nonce: random(24), epoch: epoch(device), session_binding_hex: ZEROS };
  },
  "POST session/renew": (note: Torn) => spend("renew", note, { channel_binding: ZEROS, action: ZEROS }),
  "POST approvals/start": ({ payee, amount_minor, memo }) => {
    const approval: Approval = { id: random(12), payee, amount_minor, memo, status: "waiting", created_at: Date.now() };
    approvals.unshift(approval);
    return { ...approval, flow: approval.id, options: {} };
  },
  "POST approvals/finish": async ({ flow, note }) => {
    const approval = approvals.find((a) => a.id === flow)!;
    const { id, payee, amount_minor, memo } = approval;
    const [channel_binding, action] = await Promise.all([
      hash("torn-note-app/v2/passkey\0", lastPasskey!),
      hash(["torn-note-app/v1/action", id, payee, amount_minor, memo].join("\n")),
    ]);
    await spend("approve", note, { channel_binding, action });
    approval.status = "approved";
    log("approved", THIS);
  },
  "GET approvals": () => ({ approvals }),
  "GET activity": () => ({ activity }),
  "GET me": () => {
    if (!account || !method) throw new ApiError("signed_out", "Sign in to continue.");
    const { codes, ...rest } = account;
    return { ...rest, method, fresh: true, expires_at: Date.now() + 15 * 60_000, recovery_left: codes.length };
  },
  "POST logout": ({ everywhere, forget }) => {
    if (account && everywhere) account.devices = account.devices.filter((d) => d.current);
    if (account && forget) {
      account.devices = account.devices.filter((d) => !d.current);
      halves = undefined;
    }
    method = undefined;
  },
  "POST account/remove": () => {
    account = halves = method = join = undefined;
  },
};

export async function request(verb: string, path: string, body?: unknown): Promise<unknown> {
  const remove = path.match(/^(passkeys|devices)\/(.+)$/);
  if (verb === "DELETE" && remove) {
    const list = remove[1] as "passkeys" | "devices";
    if (list === "passkeys" && account!.passkeys.length === 1)
      throw new ApiError("last_passkey", "This is your only passkey. Add another before removing it.");
    log(list === "passkeys" ? "passkey_removed" : "device_removed", THIS);
    (account![list] as Passkey[]) = account![list].filter((x) => x.id !== remove[2]);
    save();
    return { ok: true };
  }
  const stolen = path.match(/^devices\/(.+)\/stolen$/);
  if (stolen) {
    account!.devices = account!.devices.filter((d) => d.id !== stolen[1]);
    log("device_stolen", "Phone left on a train (sample)");
    save();
    return { ok: true };
  }
  const result = await routes[`${verb} ${path}`]?.(body);
  save();
  return structuredClone(result ?? { ok: true, flow: "", options: {} });
}
