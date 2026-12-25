/**
 * Drives the real app in Chrome against the real server, first as a person would, then as an
 * attacker. Build first: `npm run wasm && npm run build`, then `cargo build --release -p torn-note-app`.
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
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
    if (m.type() === "error" && !/status of 4\d\d/.test(m.text())) problems.push(`console: ${m.text()}`);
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
  await p.text("Your next note");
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
    await ada.text("Your next note");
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
    ]) {
      const body = path === "notes/enroll" ? { c0_hex: "", holder_pk_hex: "", holder_pq_pk_hex: "", hw_gate_pk_hex: "" } : {};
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
    const { note } = sent();
    assert.equal((await ada.api("POST", "session/renew", { note })).error, "note_refused");
    const flipped = note.replace(/nonce=(.{20})./, (_, a) => `nonce=${a}A`);
    assert.equal((await ada.api("POST", "session/renew", { note: flipped })).error, "note_refused");
    for (const junk of ["", "audience=app%3Arenew", "x".repeat(5000)])
      assert.equal((await ada.api("POST", "session/renew", { note: junk })).error, "note_refused");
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
    await intercept(ada, "approvals/finish", (body) => ({ ...body, note: "" }));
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

  await check("a second device signs in with a synced passkey and gets its own notes", async () => {
    const tablet = await phone();
    for (const c of await ada.credentials()) await tablet.addCredential(c);
    await tablet.page.goto(APP);
    await tablet.press("Sign in with a passkey");
    await tablet.heading("Hello, ada.lovelace");
    await tablet.text("Next in this device's book");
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
    await other.page.goto(APP);
    await other.press("Sign in with a passkey");
    await other.heading("Hello, dee");
    await dee.tab("Security");
    await dee.press("Sign out everywhere");
    await dee.page.getByRole("dialog").getByRole("button", { name: "Sign out everywhere" }).click();
    await dee.heading("Sign in without a password");
    await other.page.goto(APP);
    await other.heading("Sign in without a password");
    // Both phones hold the same key, but this one's usage counter is behind, as a clone's would be.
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
    for (let i = 1; i <= 12; i++) {
      await p.page.locator("#tear:enabled").click();
      await p.text(`No. ${i}`);
      await p.page.locator("#spend:enabled").waitFor();
    }
    await p.press("Use this note");
    await p.press("Use it again");
    await p.text("Refused. A note works once.");
    await p.shot("14-hero");
    await p.context.close();
    const dark = await phone({ dark: true });
    await dark.page.goto(ORIGIN);
    await dark.page.locator("#tear:enabled").click();
    await dark.page.locator("#spend:enabled").waitFor();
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
