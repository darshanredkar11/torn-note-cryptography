/**
 * Stands in for the server when the site is on a static host, so the app can be tried anywhere.
 * Accounts live in memory and vanish on reload. Passkey prompts are pretend; notes are real proofs.
 */

import { toHex } from "../engine";
import { ApiError, type Approval, type ActivityEntry, type Device, type Me, type Passkey } from "./client";
import type { Assertion } from "./passkeys";

const BOOK_NOTES = 256;
const random = (n: number) => toHex(crypto.getRandomValues(new Uint8Array(n)));

let account: { username: string; passkeys: Passkey[]; devices: Device[]; totp: boolean; codes: string[] } | undefined;
let method: Me["method"] | undefined;
let pendingName = "";
let approvals: Approval[] = [];
let activity: ActivityEntry[] = [];
const spent = new Set<string>();

const log = (kind: string, detail = "") => activity.unshift({ at: Date.now(), kind, detail });

let prompt: ((kind: "create" | "get") => Promise<boolean>) | undefined;
export const onPasskeyPrompt = (show: typeof prompt) => (prompt = show);

export async function passkey(kind: "create" | "get"): Promise<Assertion> {
  if (!(await prompt?.(kind))) throw new Error("The passkey request was closed. Try again when you're ready.");
  const bytes = crypto.getRandomValues(new Uint8Array(37)).buffer;
  return { credential: {}, authenticatorData: bytes, clientDataJSON: bytes };
}

function spend(note: string) {
  const device = account!.devices.find((d) => d.current);
  if (!device || spent.has(note)) throw new ApiError("note_refused", "This device's note was not accepted.");
  spent.add(note);
  device.notes_left -= 1;
  device.last_used_at = Date.now();
}

const newKey = (name: string): Passkey => ({ id: random(8), name, created_at: Date.now(), last_used_at: null });
const THIS = "This device (preview)";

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
    account = { username: pendingName, passkeys: [newKey(THIS)], devices: [], totp: false, codes: [] };
    [approvals, activity] = [[], []];
    method = "passkey";
    log("account_created", THIS);
  },
  "POST login/finish": () => {
    if (!account) throw new ApiError("unknown_passkey", "This preview has no account yet. Create one first.");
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
    if (!/^\d{6}$/.test(code.replace(/\s/g, ""))) throw new ApiError("wrong_code", "Enter any six digits in this preview.");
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
  "POST notes/enroll": ({ c0_hex }) => {
    account!.devices = account!.devices.filter((d) => !d.current);
    account!.devices.push({
      ...newKey(THIS),
      id: c0_hex,
      current: true,
      notes_left: BOOK_NOTES,
      expires_at: Date.now() + 30 * 24 * 3600 * 1000,
    });
    log("device_trusted", THIS);
    return { batch_id: "preview", delegation_vc_hex: "", batch_manifest_vc_hex: "" };
  },
  "POST notes/challenge": ({ binding_hex }) => ({ nonce: random(24), binding_hex: binding_hex ?? random(32) }),
  "POST session/renew": ({ note }) => spend(note),
  "POST approvals/start": ({ payee, amount_minor, memo }) => {
    const approval: Approval = { id: random(12), payee, amount_minor, memo, status: "waiting", created_at: Date.now() };
    approvals.unshift(approval);
    return { ...approval, flow: approval.id, options: {} };
  },
  "POST approvals/finish": ({ flow, note }) => {
    spend(note);
    approvals.find((a) => a.id === flow)!.status = "approved";
    log("approved", THIS);
  },
  "GET approvals": () => ({ approvals }),
  "GET activity": () => ({ activity }),
  "GET me": () => {
    if (!account || !method) throw new ApiError("signed_out", "Sign in to continue.");
    const { codes, ...rest } = account;
    return { ...rest, method, fresh: true, expires_at: Date.now() + 15 * 60_000, recovery_left: codes.length };
  },
  "POST logout": () => {
    if (account) account.devices = [];
    method = undefined;
  },
  "POST account/remove": () => {
    account = method = undefined;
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
    return { ok: true };
  }
  const result = routes[`${verb} ${path}`]?.(body);
  return structuredClone(result ?? { ok: true, flow: "", options: {} });
}
