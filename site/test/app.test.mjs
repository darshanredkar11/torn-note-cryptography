/**
 * Drives the real app in Chrome against the real server, first as a person would, then as an
 * attacker. Build first: `npm run wasm && npm run build`, then `cargo build --release -p torn-note-app`.
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const site = fileURLToPath(new URL("..", import.meta.url));
const server = process.env.APP_BIN ?? join(site, "../rust/target/release/torn-note-app");
const chrome = process.env.CHROME ?? ["/usr/bin/google-chrome", "/usr/bin/chromium"].find(existsSync);
const shots = process.env.SHOTS;
const PORT = 18480;
const ORIGIN = `http://localhost:${PORT}`;
const APP = `${ORIGIN}/app.html`;
const MINUTE = 60_000;

const data = mkdtempSync(join(tmpdir(), "torn-note-app-"));
if (shots) mkdirSync(shots, { recursive: true });

let child;
async function startServer() {
  child = spawn(server, { env: { PORT: String(PORT), DATA_DIR: data, WEB_DIR: join(site, "dist") }, stdio: "inherit" });
  for (let i = 0; i < 100; i++) {
    if (await fetch(`${ORIGIN}/healthz`).then((r) => r.ok, () => false)) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("The server did not start");
}
const stopServer = () =>
  new Promise((done) => {
    child.once("exit", done);
    child.kill("SIGKILL");
  });

function sql(statement, ...params) {
  const db = new DatabaseSync(join(data, "app.db"));
  db.exec("PRAGMA busy_timeout = 3000");
  try {
    return db.prepare(statement).all(...params);
  } finally {
    db.close();
  }
}

function totp(secret, step = Math.floor(Date.now() / 30_000)) {
  const bits = [...secret].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => Number.parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", key).update(counter).digest();
  const at = mac[19] & 15;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

const browser = await chromium.launch({ executablePath: chrome, args: ["--no-sandbox"] });
const problems = [];

/** A phone with its own cookies, storage and passkeys. */
async function phone({ dark = false } = {}) {
  const context = await browser.newContext({
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 2,
    hasTouch: true,
    colorScheme: dark ? "dark" : "light",
    acceptDownloads: true,
  });
  const page = await context.newPage();
  page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() === "error" && !/status of 4\d\d|net::ERR_FAILED/.test(m.text())) problems.push(`console: ${m.text()}`);
  });
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const press = (name) => page.getByRole("button", { name, exact: true }).click();
  const heading = (name) => page.getByRole("heading", { name }).waitFor({ timeout: 15_000 });
  return {
    context,
    page,
    press,
    heading,
    fill: (label, value) => page.getByLabel(label, { exact: true }).fill(value),
    tab: (name) => page.getByRole("navigation", { name: "Account" }).getByRole("link", { name }).click(),
    text: (t) => page.getByText(t).first().waitFor({ timeout: 15_000 }),
    api: (method, path, body, headers = {}) =>
      page.evaluate(
        async ([method, path, body, headers]) => {
          const r = await fetch(`/api/${path}`, {
            method,
            headers: { "Content-Type": "application/json", ...headers },
            body: body && JSON.stringify(body),
          });
          return { status: r.status, ...(await r.json()) };
        },
        [method, path, body, headers],
      ),
    credentials: async () => (await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials,
    addCredential: (credential) => cdp.send("WebAuthn.addCredential", { authenticatorId, credential }),
    forgetPasskeys: () => cdp.send("WebAuthn.clearCredentials", { authenticatorId }),
    async shot(name) {
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok(wide <= 0, `${name} scrolls sideways by ${wide}px`);
      if (shots) await page.screenshot({ path: join(shots, `${name}.png`), fullPage: true });
    },
    cookie: async () => (await context.cookies()).find((c) => c.name.endsWith("torn-note")),
  };
}

/** Let `path` run once, but hand its JSON body to `change` first. Returns what was really sent. */
async function intercept(p, path, change) {
  let seen;
  await p.page.route(
    `**/api/${path}`,
    async (route) => {
      seen = route.request().postDataJSON();
      const next = await change(structuredClone(seen));
      if (next === null) await route.abort();
      else await route.continue({ postData: JSON.stringify(next) });
    },
    { times: 1 },
  );
  return () => seen;
}

async function signUp(p, name) {
  await p.page.goto(APP);
  await p.press("Create an account");
  await p.fill("Username", name);
  await p.press("Create passkey");
  await p.heading("Trust this device");
  await p.press("Make my notes");
  await p.text("Your half of the next note");
}

/** Real synced passkeys keep no usage counter. Simulated ones do, so move this one ahead of its twin. */
let ahead = 100;
async function catchUp(p) {
  const all = await p.credentials();
  await p.forgetPasskeys();
  for (const c of all) await p.addCredential({ ...c, signCount: (ahead += 100) });
}

async function finishSetup(p) {
  await p.press("Continue");
  for (const skip of ["Skip for now", "Skip for now", "Skip and finish"]) await p.press(skip);
  await p.heading(/^Hello/);
}

async function reviewPayment(p, payee, amount) {
  await p.tab("Approvals");
  await p.press("New sample payment");
  await p.fill("Pay", payee);
  await p.fill("Amount", amount);
  await p.press("Review");
  await p.page.getByRole("button", { name: "Approve with passkey" }).waitFor();
}

/** Sign in on `newcomer` with a passkey copied from `owner`, who types in the number it shows. */
async function letIn(owner, newcomer, name) {
  await newcomer.page.goto(APP);
  await newcomer.press("Sign in with a passkey");
  await newcomer.heading("Approve this device");
  const number = await joinNumber(newcomer);
  await catchUp(owner);
  await owner.press("Approve");
  await owner.fill("Number on the new device", number);
  await owner.press("Approve with passkey");
  await owner.page.getByRole("dialog").waitFor({ state: "detached" });
  await newcomer.heading(`Hello, ${name}`);
  await newcomer.text("Your half of the next note");
  await catchUp(newcomer);
}
async function joinNumber(p) {
  const shown = p.page.locator(".join-number");
  await p.page.waitForFunction(() => /^\d{4}$/.test(document.querySelector(".join-number")?.textContent ?? ""));
  return shown.textContent();
}

const passed = [];
async function check(name, work) {
  try {
    await work();
  } catch (e) {
    console.error(`FAILED: ${name}`);
    throw e;
  }
  passed.push(name);
  console.log(`ok   ${name}`);
}

let failure;
try {
  await startServer();
  const ada = await phone();
  let secret;
  let codes;

  await check("onboarding: account, notes, recovery codes, authenticator, first approval", async () => {
    await ada.page.goto(APP);
    await ada.heading("Sign in without a password");
    await ada.shot("01-welcome");
    await ada.press("Create an account");
    await ada.shot("02-create");
    await ada.fill("Username", "Ada.Lovelace");
    await ada.press("Create passkey");
    await ada.heading("Trust this device");
    await ada.press("Make my notes");
    await ada.text("Your half of the next note");
    await ada.shot("03-notes");
    await ada.press("Continue");
    await ada.press("Show my codes");
    await ada.heading("Save these now");
    codes = await ada.page.locator(".codes li").allTextContents();
    assert.equal(new Set(codes).size, 10);
    const [download] = await Promise.all([ada.page.waitForEvent("download"), ada.page.getByRole("link", { name: "Download" }).click()]);
    assert.equal(download.suggestedFilename(), "torn-note-recovery-codes.txt");
    assert.ok(await ada.page.getByRole("button", { name: "Continue" }).isDisabled(), "must confirm saving first");
    await ada.shot("04-codes");
    await ada.page.getByLabel("I saved them somewhere safe").check();
    await ada.press("Continue");
    await ada.press("Set up codes");
    secret = (await ada.page.locator(".secret").textContent()).replace(/\s/g, "");
    await ada.page.getByAltText("QR code for your authenticator app").waitFor();
    await ada.shot("05-totp");
    await ada.fill("Six-digit code from the app", "000000");
    await ada.press("Turn on codes");
    await ada.text("That code didn't match");
    await ada.fill("Six-digit code from the app", totp(secret));
    await ada.press("Turn on codes");
    await ada.heading("Approve something");
    await ada.press("Review");
    await ada.shot("06-review");
    await ada.press("Approve with passkey");
    await ada.text("Approved: 12.50 to Corner Bakery");
    await ada.shot("07-approved");
    await ada.press("Done");
    await ada.heading("Hello, ada.lovelace");
    await ada.text("Your account is fully set up.");
    await ada.shot("08-home");
  });

  await check("every tab shows what happened", async () => {
    await ada.tab("Approvals");
    await ada.text("12.50 to Corner Bakery");
    await ada.shot("09-approvals");
    await ada.tab("Security");
    await ada.text("Chrome on Linux (this one)");
    await ada.shot("10-security");
    await ada.tab("Activity");
    for (const event of ["Payment approved", "Authenticator codes turned on", "Device trusted", "Account created"]) await ada.text(event);
    await ada.shot("11-activity");
  });

  await check("usernames: taken and malformed names are explained", async () => {
    const eve = await phone();
    await eve.page.goto(APP);
    assert.equal((await eve.api("POST", "register/start", { username: "ADA.lovelace" })).error, "username_taken");
    for (const bad of ["ab", "a b c", "<script>", "x".repeat(33)])
      assert.equal((await eve.api("POST", "register/start", { username: bad })).error, "invalid_username");
    await eve.context.close();
  });

  await check("an ended session is renewed with a note, and its old cookie dies", async () => {
    const before = await ada.cookie();
    sql("UPDATE sessions SET expires_at = ?", Date.now() - 1000);
    assert.equal((await ada.api("GET", "me")).error, "session_expired");
    await ada.page.goto(APP);
    await ada.heading("Hello, ada.lovelace");
    const after = await ada.cookie();
    assert.notEqual(before.value, after.value);
    assert.ok(after.httpOnly && after.sameSite === "Strict");
    await ada.context.addCookies([before]);
    assert.equal((await ada.api("GET", "me")).error, "signed_out");
    await ada.context.addCookies([after]);
    assert.equal((await ada.api("GET", "me")).username, "ada.lovelace");
  });

  await check("a stolen cookie alone can't outlive its session or change anything", async () => {
    const thief = await phone();
    await thief.page.goto(APP);
    await thief.context.addCookies([await ada.cookie()]);
    sql("UPDATE sessions SET passkey_at = 0");
    assert.equal((await thief.api("GET", "me")).status, 200, "a live cookie does work until it ends");
    for (const [method, path] of [
      ["POST", "recovery-codes"],
      ["POST", "totp/start"],
      ["POST", "totp/remove"],
      ["POST", "passkeys/start"],
      ["POST", "account/remove"],
      ["POST", "notes/enroll"],
      ["DELETE", `passkeys/${sql("SELECT id FROM passkeys")[0].id}`],
      ["DELETE", `devices/${sql("SELECT c0 FROM books WHERE revoked = 0")[0].c0}`],
      ["POST", `devices/${sql("SELECT c0 FROM books WHERE revoked = 0")[0].c0}/stolen`],
    ]) {
      const body = path === "notes/enroll" ? { pk_seed: "0".repeat(64), shape: { epochs: 30, notes_per_epoch: 32 }, half_a: "" } : {};
      assert.equal((await thief.api(method, path, method === "POST" ? body : undefined)).error, "fresh_passkey_required", path);
    }
    sql("UPDATE sessions SET expires_at = ?", Date.now() - 1000);
    await thief.page.goto(APP);
    await thief.heading("Sign in without a password");
    await thief.context.close();
    await ada.page.goto(APP);
    await ada.heading("Hello, ada.lovelace");
  });

  await check("protected actions ask for the passkey again when the last check is old", async () => {
    sql("UPDATE sessions SET passkey_at = ?", Date.now() - 11 * MINUTE);
    await ada.tab("Security");
    await ada.press("Turn off");
    await ada.press("Turn off codes");
    await ada.page.getByRole("dialog").waitFor({ state: "detached" });
    assert.equal((await ada.api("GET", "me")).totp, false);
    await ada.press("Set up");
    await ada.press("Set up codes");
    secret = (await ada.page.locator(".secret").textContent()).replace(/\s/g, "");
    await ada.fill("Six-digit code from the app", totp(secret));
    await ada.press("Turn on codes");
    await ada.text("On. Codes can view, not approve.");
  });

  await check("notes: a spent note is refused, whatever session or purpose it is offered for", async () => {
    const sent = await intercept(ada, "session/renew", (body) => body);
    sql("UPDATE sessions SET expires_at = ?", Date.now() - 1000);
    await ada.page.goto(APP);
    await ada.heading("Hello, ada.lovelace");
    const note = sent();
    const flip = (text) => text.replace(/.$/, (c) => (c === "0" ? "1" : "0"));
    for (const bad of [
      note,
      { ...note, nonce: flip(note.nonce) },
      { ...note, note_hex: flip(note.note_hex) },
      { ...note, note_hex: "" },
      { ...note, note_hex: "zz" },
      { ...note, note_hex: "00".repeat(5000) },
      { ...note, book: "0".repeat(64) },
      { ...note, nonce: "" },
    ])
      assert.equal((await ada.api("POST", "session/renew", bad)).error, "note_refused");
    assert.equal((await ada.api("GET", "me")).status, 200, "refusals must not end the session");
  });

  await check("approvals: the amount can't be changed between the screen and the server", async () => {
    // The network shows the person a small amount for a large stored one.
    await ada.page.route("**/api/approvals/start", async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      await route.fulfill({ response, json: { ...json, amount_minor: 100 } });
    }, { times: 1 });
    await reviewPayment(ada, "Mallory", "9000");
    await ada.page.locator(".review .amount", { hasText: "1.00" }).waitFor();
    await ada.press("Approve with passkey");
    await ada.text("This device's note was not accepted.");
    assert.equal(sql("SELECT status FROM approvals WHERE payee = 'Mallory'")[0].status, "refused");
  });

  await check("approvals: a captured approval can't be replayed or moved to another action", async () => {
    await ada.page.goto(APP);
    await ada.page.reload();
    const sent = await intercept(ada, "approvals/finish", (body) => body);
    await reviewPayment(ada, "Bob", "5");
    await ada.press("Approve with passkey");
    await ada.text("Approved: 5.00 to Bob");
    const captured = sent();
    assert.equal((await ada.api("POST", "approvals/finish", captured)).error, "approval_expired");
    const other = await ada.api("POST", "approvals/start", { payee: "Eve", amount_minor: 500, memo: "" });
    assert.equal((await ada.api("POST", "approvals/finish", { ...captured, flow: other.flow })).error, "passkey_failed");
    assert.equal(sql("SELECT status FROM approvals WHERE payee = 'Eve'")[0].status, "refused");
  });

  await check("approvals: a passkey without a note is not enough", async () => {
    await ada.page.goto(`${APP}#home`);
    await ada.page.reload();
    await intercept(ada, "approvals/finish", (body) => ({ ...body, note: { ...body.note, note_hex: "" } }));
    await reviewPayment(ada, "NoNote", "5");
    await ada.press("Approve with passkey");
    await ada.text("This device's note was not accepted.");
  });

  await check("approvals: bad amounts and names are refused", async () => {
    for (const bad of [{ amount_minor: 0 }, { amount_minor: -5 }, { amount_minor: 1e12 }, { payee: " " }, { payee: "a\nb" }, { payee: "x".repeat(61) }, { memo: "x".repeat(121) }])
      assert.equal((await ada.api("POST", "approvals/start", { payee: "Ok", amount_minor: 100, memo: "", ...bad })).status, 400, JSON.stringify(bad));
  });

  await check("accounts are separate: one person's notes, passkeys and devices don't work for another", async () => {
    const eve = await phone();
    await signUp(eve, "eve");
    await finishSetup(eve);
    const [adasBook] = sql("SELECT c0 FROM books JOIN users ON users.id = user_id WHERE username = 'ada.lovelace' AND revoked = 0");
    const [adasKey] = sql("SELECT passkeys.id FROM passkeys JOIN users ON users.id = user_id WHERE username = 'ada.lovelace'");
    assert.equal((await eve.api("DELETE", `devices/${adasBook.c0}`)).error, "not_found");
    assert.equal((await eve.api("DELETE", `passkeys/${adasKey.id}`)).error, "not_found");
    // Ada's own cookie in Eve's browser: Eve's book must not renew it.
    const eves = await eve.cookie();
    await eve.context.addCookies([await ada.cookie()]);
    sql("UPDATE sessions SET expires_at = ?", Date.now() - 1000);
    await eve.page.goto(APP);
    await eve.heading("Sign in without a password");
    await eve.context.addCookies([eves]);
    await eve.page.goto(APP);
    await eve.heading("Hello, eve");
    await eve.context.close();
    await ada.page.goto(APP);
    await ada.heading("Hello, ada.lovelace");
  });

  await check("a stolen passkey gets nowhere on a new device", async () => {
    const owner = await phone();
    await signUp(owner, "ruth");
    await finishSetup(owner);
    const thief = await phone();
    for (const c of await owner.credentials()) await thief.addCredential(c);
    await thief.page.goto(APP);
    await thief.press("Sign in with a passkey");
    await thief.heading("Approve this device");
    await thief.shot("21-waiting");
    const number = await joinNumber(thief);

    // It can look at nothing, change nothing, and let nobody in, itself included.
    const { username, method, ...rest } = await thief.api("GET", "me");
    assert.deepEqual([username, method, rest.devices, rest.passkeys, rest.recovery_left], ["ruth", "new", [], [], 0]);
    for (const [verb, path, body] of [
      ["GET", "activity"], ["GET", "approvals"], ["GET", "joins"],
      ["POST", "passkeys/start", {}], ["POST", "recovery-codes", {}], ["POST", "totp/start", {}], ["POST", "account/remove", {}],
      ["POST", "reauth/start", {}], ["POST", "joins/refuse", { id: "x" }], ["POST", "joins/approve/start", { id: "x" }],
      ["POST", "approvals/start", { payee: "Mallory", amount_minor: 1, memo: "" }], ["POST", "logout", { everywhere: true }],
      ["POST", "notes/enroll", { pk_seed: "00".repeat(32), shape: { epochs: 30, notes_per_epoch: 32 }, half_a: "00".repeat(960 * 32) }],
    ])
      assert.equal((await thief.api(verb, path, body)).error, "device_not_approved", path);
    // A note from a book of its own making is no use, nor is the owner's old one.
    const note = { book: "00".repeat(32), nonce: "00".repeat(40), note_hex: "00" };
    for (const path of ["session/known", "notes/challenge"])
      assert.equal((await thief.api("POST", path, { ...note, purpose: "renew" })).error, "note_refused", path);

    // The owner is told, without the number. Wrong numbers turn the device away.
    await owner.text("A new device wants in");
    await owner.shot("22-asks");
    const [join] = (await owner.api("GET", "joins")).joins;
    assert.deepEqual(Object.keys(join).sort(), ["created_at", "device", "id"]);
    await catchUp(owner);
    await owner.press("Approve");
    await owner.shot("23-number");
    for (let i = 1; i <= 3; i++) {
      await owner.fill("Number on the new device", String((Number(number) + i) % 10_000).padStart(4, "0"));
      await owner.press("Approve with passkey");
      await owner.text(i < 3 ? "That isn't the number" : "That device was turned away");
    }
    await thief.heading("Sign in without a password");
    assert.equal((await owner.api("GET", "me")).devices.length, 1);

    // Trying again, the owner says no.
    await owner.press("Cancel");
    await catchUp(thief);
    await thief.press("Sign in with a passkey");
    await thief.heading("Approve this device");
    await owner.press("It isn't me");
    await owner.text("That device was turned away. It had your passkey");
    await thief.heading("Sign in without a password");
    const kinds = (await owner.api("GET", "activity")).activity.map((a) => a.kind);
    assert.deepEqual([kinds.filter((k) => k === "device_waiting").length, kinds.filter((k) => k === "device_refused").length], [2, 2]);
    await owner.context.close();
    await thief.context.close();
  });

  await check("an approval for one new device can't be used for another", async () => {
    const [owner, mine, thief] = [await phone(), await phone(), await phone()];
    await signUp(owner, "sol");
    await finishSetup(owner);
    for (const p of [mine, thief]) {
      for (const c of await owner.credentials()) await p.addCredential(c);
      await catchUp(p);
      await p.page.goto(APP);
      await p.press("Sign in with a passkey");
      await p.heading("Approve this device");
    }
    const [own, other] = [await joinNumber(mine), await joinNumber(thief)];
    const { joins } = await owner.api("GET", "joins");
    assert.equal(joins.length, 2);
    // The owner's note is for `mine`. Someone in the middle points it at the thief's request instead.
    await catchUp(owner);
    await owner.page.locator(".join").first().waitFor();
    await owner.page.locator(".join").first().getByRole("button", { name: "Approve" }).click();
    await owner.fill("Number on the new device", own);
    if (own !== other) {
      await intercept(owner, "joins/approve/start", (body) => ({ id: joins.find((j) => j.id !== body.id).id }));
      await owner.press("Approve with passkey");
      await owner.text("That isn't the number");
      assert.equal((await thief.api("GET", "me")).method, "new");
    }
    await owner.fill("Number on the new device", own);
    await owner.press("Approve with passkey");
    await mine.heading("Hello, sol");
    assert.equal((await thief.api("GET", "me")).method, "new");
    for (const p of [owner, mine, thief]) await p.context.close();
  });

  await check("a trusted device signs in again by itself, and a recovery code lets a new one in", async () => {
    const [owner, next] = [await phone(), await phone()];
    await signUp(owner, "tess");
    await finishSetup(owner);
    const [code] = (await owner.api("POST", "recovery-codes", {})).codes;
    await owner.tab("Security");
    await owner.press("Sign out");
    await owner.press("Sign in with a passkey");
    await owner.heading("Hello, tess");
    assert.equal((await owner.api("GET", "me")).devices.length, 1);
    // The phone is lost. A new one with the synced passkey gets in with a code, once.
    for (const c of await owner.credentials()) await next.addCredential(c);
    await owner.context.close();
    await next.page.goto(APP);
    await next.press("Sign in with a passkey");
    await next.press("Use a recovery code instead");
    await next.fill("Recovery code", "AAAA-AAAA-AAAA-AAAA");
    await next.press("Let this device in");
    await next.text("That recovery code didn't match.");
    await next.fill("Recovery code", code);
    await next.press("Let this device in");
    await next.heading("Hello, tess");
    assert.equal((await next.api("GET", "me")).recovery_left, 9);
    // Forgetting a device means it has to be let in again, even as the only one.
    await next.tab("Security");
    await next.press("Forget this device");
    await next.page.getByRole("dialog").getByRole("button", { name: "Forget this device" }).click();
    await next.press("Sign in with a passkey");
    await next.heading("Approve this device");
    await next.context.close();
  });

  await check("a second device is let in by the first and gets its own notes", async () => {
    const tablet = await phone();
    for (const c of await ada.credentials()) await tablet.addCredential(c);
    await letIn(ada, tablet, "ada.lovelace");
    assert.equal((await tablet.api("GET", "me")).devices.length, 2);
    // Ada removes the tablet. It is signed out at once and its notes stop working.
    await ada.page.goto(`${APP}#security`);
    await ada.page.reload();
    const other = ada.page.getByRole("listitem").filter({ hasText: "notes left" }).filter({ hasNotText: "this one" });
    await other.getByRole("button", { name: "Remove" }).click();
    await ada.press("Stop trusting");
    await other.waitFor({ state: "detached" });
    await tablet.page.goto(APP);
    await tablet.heading("Sign in without a password");
    await tablet.context.close();
  });

  await check("authenticator codes: view only, one use each", async () => {
    const borrowed = await phone();
    await borrowed.page.goto(APP);
    await borrowed.press("I can't use my passkey");
    await borrowed.shot("12-backup");
    await borrowed.fill("Username", "ada.lovelace");
    sql("UPDATE users SET totp_last_step = 0");
    const code = totp(secret);
    await borrowed.fill("Six-digit code", code);
    await borrowed.press("Continue");
    await borrowed.heading("Hello, ada.lovelace");
    await borrowed.text("you can look but not change anything");
    assert.equal((await borrowed.api("POST", "approvals/start", { payee: "x", amount_minor: 1, memo: "" })).error, "passkey_required");
    assert.equal((await borrowed.api("POST", "recovery-codes", {})).error, "passkey_required");
    assert.equal((await borrowed.api("POST", "backup/totp", { username: "ada.lovelace", code })).error, "wrong_code", "codes are single use");
    await borrowed.context.close();
  });

  await check("recovery: a code replaces a lost passkey, once, and does nothing else", async () => {
    const replacement = await phone();
    await replacement.page.goto(APP);
    await replacement.press("I can't use my passkey");
    await replacement.page.getByLabel(/Recovery code/).first().check();
    await replacement.fill("Username", "ada.lovelace");
    await replacement.page.locator("input.code").fill(codes[0].toLowerCase());
    await replacement.press("Continue");
    await replacement.heading("Add a new passkey");
    await replacement.shot("13-recover");
    for (const path of ["recovery-codes", "totp/remove", "account/remove"])
      assert.equal((await replacement.api("POST", path, {})).error, "passkey_required");
    await replacement.press("Create passkey");
    await replacement.heading("Hello, ada.lovelace");
    assert.equal((await replacement.api("GET", "me")).recovery_left, 9);
    assert.equal((await replacement.api("POST", "backup/recovery", { username: "ada.lovelace", code: codes[0] })).error, "wrong_code");
    // The new passkey signs in by itself.
    await replacement.tab("Security");
    await replacement.press("Sign out");
    await replacement.press("Sign in with a passkey");
    await replacement.heading("Hello, ada.lovelace");
    await replacement.context.close();
  });

  await check("a removed passkey can't sign in, and the last one can't be removed", async () => {
    const [oldest] = (await ada.api("GET", "me")).passkeys;
    await ada.page.goto(`${APP}#security`);
    await ada.page.reload();
    const keys = ada.page.locator("section", { hasText: "Passkeys" }).first();
    await keys.getByRole("button", { name: "Remove" }).first().click();
    await ada.press("Remove passkey");
    await ada.page.getByRole("dialog").waitFor({ state: "detached" });
    const left = (await ada.api("GET", "me")).passkeys;
    assert.ok(left.length === 1 && left[0].id !== oldest.id);
    assert.equal((await ada.api("DELETE", `passkeys/${left[0].id}`)).error, "last_passkey");
    const stale = await phone();
    for (const c of await ada.credentials()) await stale.addCredential(c);
    await stale.page.goto(APP);
    await stale.press("Sign in with a passkey");
    await stale.text("No account here uses that passkey");
    await stale.context.close();
  });

  await check("a server killed and restarted still refuses spent notes and keeps accounts", async () => {
    const bob = await phone();
    await signUp(bob, "bob");
    await finishSetup(bob);
    const sent = await intercept(bob, "session/renew", (body) => body);
    sql("UPDATE sessions SET expires_at = ?", Date.now() - 1000);
    await bob.page.goto(APP);
    await bob.heading("Hello, bob");
    await stopServer();
    await startServer();
    assert.equal((await bob.api("POST", "session/renew", sent())).error, "note_refused");
    await reviewPayment(bob, "After restart", "1");
    await bob.press("Approve with passkey");
    await bob.text("Approved: 1.00 to After restart");
    await bob.context.close();
  });

  await check("one note sent sixteen times at once is accepted once", async () => {
    const ivy = await phone();
    await signUp(ivy, "ivy");
    await finishSetup(ivy);
    for (let round = 0; round < 5; round++) {
      const sent = await intercept(ivy, "session/renew", () => null);
      sql("UPDATE sessions SET expires_at = ?", Date.now() - 1000);
      await ivy.page.reload();
      await ivy.heading("Sign in without a password");
      const all = await Promise.all(Array.from({ length: 16 }, () => ivy.api("POST", "session/renew", sent())));
      assert.equal(all.filter((r) => r.status === 200).length, 1);
    }
    await ivy.context.close();
  });

  await check("notes: a new day brings new ones, yesterday's are forgotten, and the server's store doesn't grow", async () => {
    const kim = await phone();
    await signUp(kim, "kim");
    await finishSetup(kim);
    const stored = () => sql("SELECT length(halves) AS n FROM books JOIN users ON users.id = user_id WHERE username = 'kim' AND revoked = 0")[0].n;
    const left = async () => (await kim.api("GET", "me")).devices[0].notes_left;
    const day = async (days) => {
      sql("UPDATE books SET created_at = created_at - ? WHERE user_id = (SELECT id FROM users WHERE username = 'kim')", days * 86_400_000);
      await kim.page.reload();
      await kim.heading("Hello, kim");
    };
    const pay = async () => {
      await reviewPayment(kim, "Daily", "1");
      await kim.press("Approve with passkey");
      await kim.text("Approved: 1.00 to Daily");
      await kim.press("Done");
      await kim.tab("Home");
    };
    const first = stored();
    await pay();
    assert.equal(await left(), 31);
    await day(1);
    assert.equal(await left(), 32);
    const sizes = [];
    for (const jump of [0, 1, 5, 2]) {
      await day(jump);
      await pay();
      sizes.push(stored());
    }
    assert.ok(Math.max(...sizes) < first * 2.2, `stays small: ${first}, then ${sizes}`);
    // Use up the day. One of the last notes signs for the next book, so nobody has to be asked.
    const book = async () => (await kim.api("GET", "me")).devices[0].id;
    const old = await book();
    sql("UPDATE sessions SET passkey_at = 0");
    let turned = 0;
    for (let n = await left(); n > 0 && !turned; n--) {
      sql("UPDATE sessions SET expires_at = ?", Date.now() - 1000);
      await kim.page.reload();
      await kim.heading("Hello, kim");
      if ((await book()) !== old) turned = n;
    }
    assert.ok(turned > 1, "a new book before the old one ran out");
    assert.equal(await left(), 32);
    await pay();
    assert.equal(await left(), 31);
    assert.equal((await kim.api("GET", "me")).devices.length, 1);
    await kim.context.close();
  });

  await check("stolen phone: reporting it destroys the server's halves, for good", async () => {
    const [owner, thief] = [await phone(), await phone()];
    await signUp(owner, "gus");
    await finishSetup(owner);
    for (const c of await owner.credentials()) await thief.addCredential(c); // the thief even knows the screen lock
    await letIn(owner, thief, "gus"); // a second phone, stolen later
    const before = await thief.api("GET", "me");
    const stolen = before.devices.find((d) => d.current).id;
    assert.equal((await thief.api("POST", `devices/${stolen}/stolen`)).error, "this_device");
    const sealed = Buffer.from(sql("SELECT halves FROM books WHERE c0 = ?", stolen)[0].halves);
    const onDisk = () => readdirSync(data).some((f) => f.startsWith("app.db") && readFileSync(join(data, f)).includes(sealed.subarray(0, 64)));
    assert.ok(onDisk(), "the halves are there to begin with");

    await owner.page.goto(`${APP}#security`);
    await owner.page.reload();
    await owner.press("Report stolen");
    await owner.shot("17-report");
    await owner.page.getByRole("dialog").getByRole("button", { name: "Report stolen" }).click();
    await owner.page.getByRole("dialog").waitFor({ state: "detached" });
    assert.equal((await owner.api("GET", "me")).devices.length, 1);
    assert.equal(sql("SELECT halves FROM books WHERE c0 = ?", stolen)[0].halves, null);
    assert.ok(!onDisk(), "no copy may be left in the database files");

    // The owner carries on. The thief sees nothing of it.
    await catchUp(owner);
    await reviewPayment(owner, "Private Doctor", "80");
    await owner.press("Approve with passkey");
    await owner.text("Approved: 80.00 to Private Doctor");

    // The thief is told everything worked.
    await thief.page.reload();
    await thief.heading("Hello, gus");
    const after = await thief.api("GET", "me");
    assert.deepEqual(Object.keys(after), Object.keys(before));
    assert.deepEqual(Object.keys(after.devices[0]), Object.keys(before.devices[0]));
    assert.equal(after.method, "passkey");
    await catchUp(thief);
    await reviewPayment(thief, "Mallory", "900");
    await thief.press("Approve with passkey");
    await thief.text("Approved: 900.00 to Mallory");
    await thief.press("Done");
    await thief.shot("18-thief");
    const seen = (await thief.api("GET", "approvals")).approvals;
    assert.deepEqual(seen.map((a) => [a.payee, a.status]), [["Mallory", "approved"]]);
    assert.ok(!JSON.stringify(await thief.api("GET", "activity")).match(/stolen|blocked|device_/));
    for (const [method, path, body] of [["POST", "recovery-codes", {}], ["POST", "passkeys/start", {}], ["DELETE", `devices/${after.devices[0].id}`], ["POST", "logout", { everywhere: true }]])
      assert.equal((await thief.api(method, path, body)).error, "fresh_passkey_required", path);
    await thief.api("POST", "logout", { everywhere: false });

    // Nothing happened, and the owner knows.
    await owner.page.reload();
    await owner.heading("Approvals");
    await owner.text("Blocked, stolen device");
    await owner.shot("19-blocked");
    assert.equal(sql("SELECT status FROM approvals WHERE payee = 'Mallory' AND amount_minor = 90000")[0].status, "blocked");
    await owner.tab("Activity");
    await owner.text("Blocked an approval from a stolen device");
    await owner.context.close();
    await thief.context.close();
  });

  await check("stolen phone: not even editing the database brings its notes back", async () => {
    const [owner, thief] = [await phone(), await phone()];
    await signUp(owner, "hal");
    await finishSetup(owner);
    for (const c of await owner.credentials()) await thief.addCredential(c);
    await letIn(owner, thief, "hal"); // a second phone, stolen later
    const id = (await thief.api("GET", "me")).devices.find((d) => d.current).id;
    assert.equal((await owner.api("POST", `devices/${id}/stolen`)).status, 200);
    sql("UPDATE books SET revoked = 0, stolen = 0 WHERE c0 = ?", id);
    sql("UPDATE sessions SET method = 'passkey', passkey_at = ? WHERE book = ?", Date.now(), id);
    await thief.page.reload();
    await thief.heading("Hello, hal");
    await catchUp(thief);
    await reviewPayment(thief, "Mallory", "7");
    await thief.press("Approve with passkey");
    await thief.text("This device's note was not accepted.");
    assert.equal(sql("SELECT status FROM approvals WHERE payee = 'Mallory' AND amount_minor = 700")[0].status, "refused");
    await owner.context.close();
    await thief.context.close();
  });

  await check("stolen phone: answers to the thief look and take the same as real ones", async () => {
    const [owner, thief] = [await phone(), await phone()];
    await signUp(owner, "jo.b");
    await finishSetup(owner);
    for (const c of await owner.credentials()) await thief.addCredential(c);
    await letIn(owner, thief, "jo.b"); // a second phone, stolen later
    const id = (await thief.api("GET", "me")).devices.find((d) => d.current).id;
    assert.equal((await owner.api("POST", `devices/${id}/stolen`)).status, 200);
    const measure = async (p) => {
      const times = [];
      let shape;
      for (let i = 0; i < 7; i++) {
        const sent = await intercept(p, "session/renew", () => null);
        sql("UPDATE sessions SET expires_at = ?", Date.now() - 1000);
        await p.page.reload();
        await p.heading("Sign in without a password");
        const r = await p.page.evaluate(async (body) => {
          const t = performance.now();
          const r = await fetch("/api/session/renew", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
          const text = await r.text();
          return { ms: performance.now() - t, status: r.status, size: text.length, keys: Object.keys(JSON.parse(text)) };
        }, sent());
        times.push(r.ms);
        shape = [r.status, r.size, r.keys];
      }
      return { median: times.sort((a, b) => a - b)[3], shape };
    };
    const [real, shadow] = [await measure(owner), await measure(thief)];
    assert.deepEqual(shadow.shape, real.shape);
    assert.ok(Math.abs(real.median - shadow.median) < 15, `${real.median} ms against ${shadow.median} ms`);
    await owner.context.close();
    await thief.context.close();
  });

  await check("stolen phone, and it was the only one: a recovery code is enough to report it", async () => {
    const [lost, borrowed] = [await phone(), await phone()];
    await signUp(lost, "lena");
    await finishSetup(lost);
    const [code] = (await lost.api("POST", "recovery-codes", {})).codes;
    await borrowed.page.goto(APP);
    await borrowed.press("I can't use my passkey");
    await borrowed.page.getByLabel(/Recovery code/).first().check();
    await borrowed.fill("Username", "lena");
    await borrowed.page.locator("input.code").fill(code);
    await borrowed.press("Continue");
    await borrowed.heading("Was a device stolen?");
    await borrowed.shot("20-recover-stolen");
    await borrowed.press("Report stolen");
    await borrowed.page.getByRole("dialog").getByRole("button", { name: "Report stolen" }).click();
    await borrowed.page.getByRole("dialog").waitFor({ state: "detached" });
    assert.equal(sql("SELECT count(*) AS n FROM books JOIN users ON users.id = user_id WHERE username = 'lena' AND halves IS NOT NULL")[0].n, 0);
    await borrowed.press("Create passkey");
    await borrowed.heading("Hello, lena");
    await reviewPayment(lost, "Mallory", "3");
    await lost.press("Approve with passkey");
    await lost.text("Approved: 3.00 to Mallory");
    assert.equal(sql("SELECT status FROM approvals WHERE payee = 'Mallory' AND amount_minor = 300")[0].status, "blocked");
    await lost.context.close();
    await borrowed.context.close();
  });

  await check("two tabs renewing at once don't fight over a note", async () => {
    const cy = await phone();
    await signUp(cy, "cyd");
    await finishSetup(cy);
    const second = await cy.context.newPage();
    await second.goto(APP);
    for (let i = 0; i < 3; i++) {
      sql("UPDATE sessions SET expires_at = ?", Date.now() - 1000);
      await Promise.all([cy.page.reload(), second.reload()]);
      for (const p of [cy.page, second]) await p.getByRole("heading", { name: "Hello, cyd" }).waitFor({ timeout: 15_000 });
    }
    await cy.context.close();
  });

  await check("signing out everywhere works, a cloned passkey is refused, and deleting leaves nothing", async () => {
    const dee = await phone();
    await signUp(dee, "dee");
    await finishSetup(dee);
    const other = await phone();
    for (const c of await dee.credentials()) await other.addCredential(c);
    await letIn(dee, other, "dee");
    const early = await dee.credentials();
    await dee.tab("Security");
    await dee.press("Sign out everywhere");
    await dee.page.getByRole("dialog").getByRole("button", { name: "Sign out everywhere" }).click();
    await dee.heading("Sign in without a password");
    await other.page.goto(APP);
    await other.heading("Sign in without a password");
    await catchUp(other);
    await other.press("Sign in with a passkey");
    await other.heading("Approve this device");
    // Both phones hold the same key, but this one's usage counter is behind, as a clone's would be.
    await dee.forgetPasskeys();
    for (const c of early) await dee.addCredential(c);
    await dee.press("Sign in with a passkey");
    await dee.text("That passkey could not be checked.");
    const [key] = await other.credentials();
    await dee.forgetPasskeys();
    await dee.addCredential({ ...key, signCount: key.signCount + 1 });
    // And deleting the account leaves nothing behind.
    await dee.press("Sign in with a passkey");
    await dee.heading(/Hello, dee/);
    await dee.tab("Security");
    await dee.press("Delete account");
    await dee.page.getByRole("dialog").getByRole("button", { name: "Delete account" }).click();
    await dee.heading("Sign in without a password");
    assert.equal(sql("SELECT count(*) AS n FROM users WHERE username = 'dee'")[0].n, 0);
    for (const table of ["passkeys", "books", "sessions", "activity"])
      assert.equal(sql(`SELECT count(*) AS n FROM ${table} WHERE user_id NOT IN (SELECT id FROM users)`)[0].n, 0);
    await dee.context.close();
    await other.context.close();
  });

  await check("other sites can't make requests, and pages carry strict security headers", async () => {
    for (const origin of [undefined, "https://evil.example", "null", `http://localhost:${PORT + 1}`]) {
      const r = await fetch(`${ORIGIN}/api/logout`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(origin && { Origin: origin }) },
        body: "{}",
      });
      assert.equal(r.status, 403, String(origin));
    }
    const { headers } = await fetch(APP);
    assert.match(headers.get("content-security-policy"), /default-src 'none'.*frame-ancestors 'none'/);
    assert.equal(headers.get("x-content-type-options"), "nosniff");
    const api = await fetch(`${ORIGIN}/api/me`);
    assert.equal(api.headers.get("cache-control"), "no-store");
    for (const path of ["/../data/app.db", "/%2e%2e/%2e%2e/etc/passwd", "/app.db"])
      assert.equal((await fetch(ORIGIN + path)).status, 404, path);
    assert.equal((await fetch(`${ORIGIN}/api/nope`)).status, 404);
  });

  await check("stored data holds no usable secrets", async () => {
    const dump = JSON.stringify(["users", "passkeys", "recovery_codes", "sessions", "books"].map((t) => sql(`SELECT * FROM ${t}`)));
    assert.ok(!dump.includes(secret));
    for (const c of codes) assert.ok(!dump.includes(c) && !dump.includes(c.replaceAll("-", "")));
    assert.ok(!dump.includes((await ada.cookie()).value));
  });

  await check("guessing backup codes locks out, without locking the passkey", async () => {
    const fay = await phone();
    await signUp(fay, "fay");
    await finishSetup(fay);
    const guess = (username) => fay.api("POST", "backup/totp", { username, code: "123456" });
    const [known, unknown] = [[], []];
    for (let i = 0; i < 6; i++) known.push((await guess("fay")).error);
    for (let i = 0; i < 6; i++) unknown.push((await guess("nobody.here")).error);
    assert.deepEqual(known, [...Array(5).fill("wrong_code"), "too_many_attempts"]);
    assert.deepEqual(unknown, known, "unknown names must look the same");
    await fay.context.clearCookies();
    await fay.page.reload();
    await fay.press("Sign in with a passkey");
    await fay.heading("Hello, fay");
    await fay.context.close();
  });

  await check("site: every page works on a phone, links resolve, and the home page makes real notes", async () => {
    const p = await phone();
    const seen = new Set();
    const queue = ["/index.html"];
    while (queue.length) {
      const path = queue.pop();
      if (seen.has(path)) continue;
      seen.add(path);
      const response = await p.page.goto(ORIGIN + path);
      assert.equal(response.status(), 200, path);
      assert.equal(await p.page.locator("h1").count() >= (path === "/app.html" ? 0 : 1), true, `${path} needs a heading`);
      await p.shot(`site-${path.replace(/\W+/g, "-")}`);
      for (const link of await p.page.locator("a[href]").evaluateAll((all) => all.map((a) => a.href))) {
        const url = new URL(link);
        if (url.origin !== ORIGIN) continue;
        queue.push(url.pathname);
        if (url.hash && url.pathname === path && path !== "/app.html")
          assert.equal(await p.page.locator(`[id="${url.hash.slice(1)}"]`).count(), 1, link);
      }
    }
    assert.ok(seen.size >= 11, `only ${seen.size} pages found`);
    await p.page.goto(ORIGIN);
    const step = async (button, text) => {
      await p.page.locator("button:enabled", { hasText: button }).click();
      await p.text(text);
    };
    for (let i = 1; i <= 6; i++) {
      await step("Use this note", "Accepted. Both halves signed");
      if (i === 1) await p.shot("14-hero");
      await step("Use it again", "Refused. The server's half is gone");
      await step(i < 6 ? "Take the next note" : "Start a new book", "A new note.");
    }
    await step("Report phone stolen", "The server destroyed its half");
    await step("Try one as the thief", "Refused. The thief holds half a note");
    await p.shot("14-hero-thief");
    await p.context.close();
    const dark = await phone({ dark: true });
    await dark.page.goto(ORIGIN);
    await dark.shot("15-dark-home");
    await signUp(dark, "night.owl");
    await dark.shot("16-dark-notes");
    await dark.context.close();
  });

  assert.deepEqual(problems, [], "the browser reported errors");
  console.log(`\nAll ${passed.length} app checks passed`);
} catch (e) {
  failure = e;
  console.error(e);
  if (problems.length) console.error("Browser problems:", problems);
  if (shots) for (const [i, p] of browser.contexts().flatMap((c) => c.pages()).entries()) await p.screenshot({ path: join(shots, `fail-${i}.png`) }).catch(() => {});
} finally {
  await browser.close();
  child?.kill("SIGKILL");
  rmSync(data, { recursive: true, force: true });
}
process.exit(failure ? 1 : 0);
