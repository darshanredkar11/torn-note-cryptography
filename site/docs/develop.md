# Work on the code

## What's where

| Folder | Contents |
|---|---|
| `site/` | This site, these docs and the app's screens |
| `products/passwordless-app/` | The app's server: accounts, passkeys, codes and approvals |
| `products/passwordless-sidecar/` | The note server and the SDKs |
| `products/agent-access/` | Single-use approvals for AI agent tool calls |
| `pillars/01-core/src/split-note/` | Notes torn in two, for the device and the server |
| `pillars/` | The rest of the cryptography: proofs, credentials, spent-note records and server syncing |
| `lean/` | Formal proofs about a model of the protocol, not about the Rust code itself |
| `rust/` | Workspace file for all the Rust code |

## Run it from source

You need Rust, a C compiler, Node.js 22 or newer, and Rust's WebAssembly target:

```sh
rustup target add wasm32-unknown-unknown
cd site
npm install
npm run wasm    # note engine for the browser
npm run build   # site, docs and app into site/dist
cd ../rust
WEB_DIR=../site/dist cargo run --release -p torn-note-app
```

Open `http://localhost:8080/app.html`. Use `localhost`, not `127.0.0.1`: passkeys need a name.

## Test it

```sh
cd rust && cargo test --workspace -- --test-threads=1
cd site && npm run typecheck && npm test
```

`npm test` starts the real server and drives the app in Chrome with a virtual passkey. It covers setup, recovery and approvals, then attacks each of them, including as a thief with a stolen phone. Set `CHROME` if Chrome isn't in a standard place.

The note server has its own live suites:

```sh
cd rust
cargo build --release --bins --lib -p torn-note-server -p torn-note-sdk-core -p torn-note-agent-guard
python3 ../scripts/e2e_blackbox_suite.py
python3 ../scripts/cluster_security_suite.py
```

To see the size and speed of the STARK proofs: `cargo run --release -p torn-note-zk-stark --example stark_bench`.

## Change these docs

Each page is a Markdown file in `site/docs`. The list of pages and their order is at the top of `site/build.mjs`.

## The demo

Without a server, for example on GitHub Pages, the app runs as a demo. The account is kept in that browser only, and passkey prompts are pretend. Both halves of the notes are real, and both live in your browser. That stand-in is `site/src/app/preview.ts`.
