/** Checks the installable app on a static host with no server: setup, reload, offline use and updates. */

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname } from "node:path";
import { chromium } from "playwright-core";

const dist = new URL("../dist/", import.meta.url);
const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".wasm": "application/wasm", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2", ".webmanifest": "application/manifest+json" };
let missing = 404;
// Served below a folder, as GitHub Pages does.
const server = createServer(async (request, response) => {
  const path = new URL(request.url, "http://x").pathname.replace(/^\/repo\//, "") || "index.html";
  const body = await readFile(new URL(path, dist)).catch(() => undefined);
  response.writeHead(body ? 200 : missing, { "Content-Type": body ? types[extname(path)] : "text/html" });
  response.end(body ?? "<h1>Not here</h1>");
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
const base = `http://localhost:${server.address().port}/repo/`;

const browser = await chromium.launch({ executablePath: process.env.CHROME ?? "/usr/bin/google-chrome", args: ["--no-sandbox"] });
const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
const page = await context.newPage();
page.setDefaultTimeout(15_000);
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
const press = (name) => page.getByRole("button", { name, exact: true }).click();
const heading = (name) => page.getByRole("heading", { name }).waitFor();

try {
  missing = 503;
  await page.goto(`${base}app.html`);
  await heading("Can't open your account");
  assert.equal(await page.getByText("Demo.").count(), 0);
  missing = 404;
  await press("Try again");
  await heading("Sign in without a password");
  await page.getByText("Demo. There is no server").waitFor();
  console.log("ok   a server that is starting up is not mistaken for the demo");

  await press("Create an account");
  await page.getByLabel("Username").fill("darshan");
  await press("Create passkey");
  await press("Continue");
  await heading("Trust this device");
  await press("Make my notes");
  await page.getByText("Your half of the next note").waitFor();
  await press("Continue");
  await press("Show my codes");
  await heading("Save these now");
  await page.getByLabel("I saved").check();
  await press("Continue");
  await press("Set up codes");
  await page.getByLabel("Six-digit").fill("123456");
  await press("Turn on codes");
  await press("Review");
  await press("Approve with passkey");
  await press("Continue");
  await page.getByText("Approved: 12.50").waitFor();
  await press("Done");
  await heading("Hello, darshan");
  await page.reload();
  await heading("Hello, darshan");
  await page.getByText("31 left today").waitFor();
  await page.getByRole("link", { name: "Security" }).click();
  await press("Report stolen");
  await page.getByRole("dialog").getByRole("button", { name: "Report stolen" }).click();
  await page.getByText("Phone left on a train").waitFor({ state: "detached" });
  await page.getByRole("link", { name: "Home" }).click();
  console.log("ok   demo setup works, and the account is still there after a reload");

  const cdp = await context.newCDPSession(page);
  const { installabilityErrors } = await cdp.send("Page.getInstallabilityErrors");
  const { errors: manifestErrors } = await cdp.send("Page.getAppManifest");
  assert.deepEqual(installabilityErrors.filter((e) => e.errorId !== "in-incognito"), []);
  assert.deepEqual(manifestErrors, []);
  const manifest = JSON.parse(await readFile(new URL("manifest.webmanifest", dist), "utf8"));
  for (const image of [...manifest.icons, ...manifest.screenshots]) {
    const png = await readFile(new URL(image.src, dist));
    assert.equal(`${png.readUInt32BE(16)}x${png.readUInt32BE(20)}`, image.sizes, image.src);
  }
  await page.evaluate(() => {
    window.prompted = 0;
    const event = new Event("beforeinstallprompt", { cancelable: true });
    event.prompt = async () => void window.prompted++;
    dispatchEvent(event);
  });
  await press("Install app");
  assert.equal(await page.evaluate(() => window.prompted), 1);
  console.log("ok   Chrome accepts it as an installable app, and Install app opens the prompt");

  await page.evaluate(() => navigator.serviceWorker.ready);
  server.closeAllConnections();
  await new Promise((done) => server.close(done));
  await page.goto(`${base}app.html`);
  await heading("Hello, darshan");
  await page.getByRole("link", { name: "Approvals" }).click();
  await press("New sample payment");
  await page.getByLabel("Pay").fill("Offline Cafe");
  await page.getByLabel("Amount").fill("3.20");
  await press("Review");
  await press("Approve with passkey");
  await press("Continue");
  await page.getByText("Approved: 3.20").waitFor();
  for (const [path, title] of [["", "Half a note is worth nothing"], ["docs/security.html", "Security and limits"]]) {
    await page.goto(base + path);
    await page.getByRole("heading", { level: 1, name: title }).waitFor();
  }
  console.log("ok   offline: the demo, real proofs, home page and docs all still work");

  const story = async (view) => {
    await view.goto(base);
    const scrollTo = async (chapter) => {
      await view.locator("#story li").nth(chapter).evaluate((li) => {
        const box = li.getBoundingClientRect();
        const line = innerHeight * (innerWidth > 832 ? 0.5 : 0.77);
        scrollBy(0, box.top + box.height * 0.65 - line);
      });
      await view.waitForFunction((c) => Number(document.querySelector("#story").dataset.at) > c + 0.55 && Number(document.querySelector("#story").dataset.at) < c + 0.8, chapter);
      await view.waitForTimeout(500);
    };
    const visible = (text) =>
      view.locator("#story svg text", { hasText: text }).evaluateAll((all) =>
        all.some((t) => {
          let opacity = 1;
          for (let n = t; n.tagName !== "svg"; n = n.parentNode) opacity *= Number(n.getAttribute("opacity") ?? 1);
          return opacity > 0.5;
        }),
      );
    return { scrollTo, visible };
  };
  const calm = await browser.newPage({ viewport: { width: 1280, height: 800 }, reducedMotion: "reduce" });
  await calm.route("**/*", async (route) => {
    const path = new URL(route.request().url()).pathname.replace(/^\/repo\//, "") || "index.html";
    const body = await readFile(new URL(path, dist)).catch(() => undefined);
    await route.fulfill(body ? { body, contentType: types[extname(path)] } : { status: 404 });
  });
  calm.on("pageerror", (e) => errors.push(e.message));
  for (const view of [page, calm]) {
    const { scrollTo, visible } = await story(view);
    assert.equal(await view.locator("#story li").count(), 8);
    await scrollTo(7);
    assert.deepEqual([await visible("Blocked: 900.00"), await visible("Approved: 900.00"), await visible("password")], [true, true, false]);
    await scrollTo(0);
    assert.deepEqual([await visible("Blocked: 900.00"), await visible("password")], [false, true], "scrolling back plays it backwards");
    assert.ok(await view.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
  console.log("ok   the scroll story plays forwards and backwards, and without motion");
  assert.deepEqual(errors, []);
  console.log("\nAll 5 demo checks passed");
} catch (error) {
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/demo-failed.png` });
  throw error;
} finally {
  await browser.close();
  server.closeAllConnections();
  server.close();
}
