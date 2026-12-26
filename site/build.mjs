/** Builds the whole site into dist/: home page, docs, and the app. Links are relative, so it runs at any path. */

import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { cp, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { build } from "esbuild";
import { marked } from "marked";

const REPO = "https://github.com/darshanredkar11/torn-note-cryptography";
const DOCS = [
  ["start", "Get started"],
  ["how", "How it works"],
  ["signing-in", "Ways to sign in"],
  ["run", "Run your own"],
  ["integrate", "Add it to your service"],
  ["api", "API reference"],
  ["cluster", "Several servers"],
  ["security", "Security and limits"],
  ["circom", "Why we moved from Circom"],
  ["develop", "Work on the code"],
];

const root = new URL(".", import.meta.url);
const at = (path) => new URL(path, root);

if (!existsSync(at("public/torn-note.wasm"))) {
  console.error("public/torn-note.wasm is missing. Run: npm run wasm");
  process.exit(1);
}

await rm(at("dist"), { recursive: true, force: true });
await mkdir(at("dist/docs"), { recursive: true });
await cp(at("public"), at("dist"), { recursive: true });
await cp(at("node_modules/@fontsource-variable/archivo/files/archivo-latin-standard-normal.woff2"), at("dist/archivo.woff2"));
await build({
  absWorkingDir: root.pathname,
  entryPoints: { app: "src/app/main.tsx", hero: "src/hero.ts", "engine-worker": "src/engine-worker.ts", styles: "src/styles.css" },
  outdir: "dist",
  bundle: true,
  minify: true,
  format: "esm",
  target: "es2022",
  jsx: "automatic",
  jsxImportSource: "preact",
  external: ["archivo.woff2"],
  logLevel: "warning",
});

const icon = await readFile(at("public/icon.svg"), "utf8");

function page({ title, description, body, section, script, up = "" }) {
  const link = (href, label, id) => `<a href="${up}${href}"${id === section ? ' aria-current="page"' : ""}>${label}</a>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="${description}">
<meta name="theme-color" content="#dfe9e3" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#121a33" media="(prefers-color-scheme: dark)">
<link rel="icon" href="${up}icon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="${up}icon-180.png">
<link rel="manifest" href="${up}manifest.webmanifest">
<link rel="preload" href="${up}archivo.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${up}styles.css">
${script ? `<script type="module" src="${up}${script}"></script>` : ""}
</head>
<body>
<a class="skip" href="#content">Skip to content</a>
<header class="wrap top">
<a class="brand" href="${up}index.html">${icon.replace("<svg", '<svg aria-hidden="true"')}Torn Note</a>
<nav aria-label="Site">${link("docs/start.html", "Docs", "docs")}${link("app.html", "App", "app")}<a href="${REPO}">Code</a></nav>
</header>
<div id="content">${body}</div>
${section === "app" ? "" : `<footer class="foot"><div class="wrap">Torn Note is open source under the Apache 2.0 licence. Made by Darshan Redkar.</div></footer>`}
</body>
</html>
`;
}

const slug = (text) => text.toLowerCase().replace(/<[^>]+>|&[a-z]+;|[^\w\s-]/g, "").trim().replace(/\s+/g, "-");
marked.use({
  renderer: {
    heading({ tokens, depth }) {
      const text = this.parser.parseInline(tokens);
      return `<h${depth} id="${slug(text)}">${text}</h${depth}>\n`;
    },
    table(token) {
      const cells = (row, tag) => `<tr>${row.map((c) => `<${tag}>${this.parser.parseInline(c.tokens)}</${tag}>`).join("")}</tr>`;
      return `<div class="scroll" tabindex="0"><table><thead>${cells(token.header, "th")}</thead><tbody>${token.rows.map((r) => cells(r, "td")).join("")}</tbody></table></div>\n`;
    },
  },
});

const write = (path, html) => writeFile(at(`dist/${path}`), html);
const source = (path) => readFile(at(path), "utf8");

await write(
  "index.html",
  page({
    title: "Torn Note: half a note is worth nothing",
    description: "Sign in without passwords. Every approval is a note torn in two: one half on your phone, one on the server.",
    body: `<main>${await source("src/home.html")}</main>`,
    script: "hero.js",
  }),
);
await write(
  "app.html",
  page({
    title: "Your account, Torn Note",
    description: "Sign in, approve and manage your passkeys and devices.",
    body: `<div id="app"><noscript><p class="wrap">The app needs JavaScript to use your passkey.</p></noscript></div>`,
    section: "app",
    script: "app.js",
  }),
);
await write("404.html", page({ title: "Page not found, Torn Note", description: "", body: `<main>${await source("src/404.html")}</main>` }));

for (const [i, [id, title]] of DOCS.entries()) {
  const text = await source(`docs/${id}.md`);
  const nav = DOCS.map(([d, t]) => `<li><a href="${d}.html"${d === id ? ' aria-current="page"' : ""}>${t}</a></li>`).join("");
  const [before, after] = [DOCS[i - 1], DOCS[i + 1]];
  const turn = `<nav class="turn" aria-label="More docs">${before ? `<a href="${before[0]}.html">Back: ${before[1]}</a>` : "<span></span>"}${after ? `<a href="${after[0]}.html">Next: ${after[1]}</a>` : ""}</nav>`;
  await write(
    `docs/${id}.html`,
    page({
      title: `${title}, Torn Note docs`,
      description: `Torn Note docs: ${title}.`,
      body: `<div class="wrap docs"><aside><nav aria-label="Docs"><ul>${nav}</ul></nav></aside><main class="prose">${marked.parse(text)}${turn}</main></div>`,
      section: "docs",
      up: "../",
    }),
  );
}
const files = (await readdir(at("dist"), { recursive: true, withFileTypes: true }))
  .filter((f) => f.isFile() && !/^screenshot|^404/.test(f.name))
  .map((f) => `${f.parentPath}/${f.name}`.slice(at("dist/").pathname.length).replace(/^\/+/, ""))
  .sort();
const hash = createHash("sha256");
for (const f of files) hash.update(f).update(await readFile(at(`dist/${f}`)));
const worker = await source("src/sw.js");
await write("sw.js", worker.replace("__VERSION__", hash.digest("hex").slice(0, 12)).replace("__FILES__", JSON.stringify(files)));

console.log(`Built ${DOCS.length + 3} pages into dist/`);
