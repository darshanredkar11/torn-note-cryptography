import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import * as snarkjs from "snarkjs";
import { buildBabyjub, buildPoseidon } from "circomlibjs";

const ROOT = new URL(".", import.meta.url).pathname;
const REPO_ROOT = path.resolve(ROOT, "..", "..");
const BUILD = path.join(ROOT, "build");
const PROOFS_DIR = path.join(REPO_ROOT, "pillars", "01-core", "proofs");
const WASM = path.join(BUILD, "TornNote_js", "TornNote.wasm");
const ZKEY_FINAL = path.join(BUILD, "torn_note_final.zkey");
const VKEY_PATH = path.join(ROOT, "verification_key.json");
const PROOF_OUT = path.join(PROOFS_DIR, "groth16_proof.json");
const PUBLIC_OUT = path.join(PROOFS_DIR, "groth16_public.json");
const METRICS_OUT = path.join(PROOFS_DIR, "groth16_metrics.json");

const verifyOnly = process.argv.includes("--verify-only");

if (!existsSync(PROOFS_DIR)) {
  mkdirSync(PROOFS_DIR, { recursive: true });
}

if (verifyOnly) {
  if (!existsSync(VKEY_PATH) || !existsSync(PROOF_OUT) || !existsSync(PUBLIC_OUT)) {
    throw new Error("Missing verification_key.json or proofs/groth16_{proof,public}.json for --verify-only.");
  }
  const vKey = JSON.parse(readFileSync(VKEY_PATH, "utf8"));
  const proof = JSON.parse(readFileSync(PROOF_OUT, "utf8"));
  const publicSignals = JSON.parse(readFileSync(PUBLIC_OUT, "utf8"));

  const t0 = performance.now();
  const ok = await snarkjs.groth16.verify(vKey, publicSignals, proof);
  const verifyMs = Number((performance.now() - t0).toFixed(3));
  if (!ok) {
    throw new Error("Groth16 proof verification failed");
  }
  console.log(
    JSON.stringify(
      {
        mode: "verify-only",
        verified: ok,
        curve: proof.curve,
        protocol: proof.protocol,
        publicSignalsCount: publicSignals.length,
        verifyLatencyMs: verifyMs,
      },
      null,
      2
    )
  );
  process.exit(0);
}

if (!existsSync(WASM)) {
  throw new Error(`Missing compiled circuit ${WASM}. Run circom compilation first.`);
}
if (!existsSync(ZKEY_FINAL) || !existsSync(VKEY_PATH)) {
  console.log("[prove_and_verify] Missing .zkey or verification_key.json — running setup_groth16.mjs...");
  execFileSync(process.execPath, [path.join(ROOT, "setup_groth16.mjs")], { stdio: "inherit" });
}

const poseidon = await buildPoseidon();
const babyjub = await buildBabyjub();
const F = poseidon.F;
const fe = (x) => BigInt(F.toObject(x).toString());
const hash = (inputs) => fe(poseidon(inputs));
const point = (s) => {
  const p = babyjub.mulPointEscalar(babyjub.Base8, BigInt(s));
  return [BigInt(babyjub.F.toObject(p[0]).toString()), BigInt(babyjub.F.toObject(p[1]).toString())];
};

function makeNote(i) {
  const x = 1000003n + BigInt(i) * 1009n;
  const zA = 2000003n + BigInt(i) * 1013n;
  const zB = 3000001n + BigInt(i) * 1019n;
  const r = 4000007n + BigInt(i) * 1021n;
  const noteId = 5000009n + BigInt(i);
  return { x, zA, zB, r, noteId, X: point(x), ZA: point(zA), ZB: point(zB) };
}

function noteLeaf(n) {
  return hash([1n, n.noteId, n.X[0], n.X[1], n.ZA[0], n.ZA[1], n.ZB[0], n.ZB[1], n.r]);
}

function buildMerkle(leaves, index) {
  let level = leaves.slice();
  let idx = index;
  const siblings = [];
  const bits = [];
  while (level.length > 1) {
    bits.push(idx & 1);
    siblings.push(level[idx ^ 1]);
    const next = [];
    for (let j = 0; j < level.length; j += 2) {
      next.push(hash([level[j], level[j + 1]]));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  return { root: level[0], siblings, bits };
}

// Construct a real 256-leaf (depth-8) Torn Note inventory & authorize index 3.
const BATCH_ID = 777001n;
const MESSAGE_HASH = 987654321n;
const notes = Array.from({ length: 256 }, (_, i) => makeNote(i));
const leaves = notes.map(noteLeaf);
const selectedIndex = 3;
const selectedNote = notes[selectedIndex];
const tree = buildMerkle(leaves, selectedIndex);

const nullKey = hash([2n, selectedNote.x, selectedNote.zA, selectedNote.zB]);
const eta = hash([3n, nullKey, selectedNote.noteId, BATCH_ID]);
const txDigest = hash([5n, tree.root, BATCH_ID, eta, MESSAGE_HASH]);

const input = {
  root: tree.root.toString(),
  batch_id: BATCH_ID.toString(),
  nullifier: eta.toString(),
  txDigest: txDigest.toString(),
  x: selectedNote.x.toString(),
  zA: selectedNote.zA.toString(),
  zB: selectedNote.zB.toString(),
  noteId: selectedNote.noteId.toString(),
  r: selectedNote.r.toString(),
  siblings: tree.siblings.map(String),
  pathBits: tree.bits.map(String),
  messageHash: MESSAGE_HASH.toString(),
};

const WTNS_OUT = path.join(BUILD, "real_groth16.wtns");

const tWitness0 = performance.now();
await snarkjs.wtns.calculate(input, WASM, WTNS_OUT);
const witnessMs = Number((performance.now() - tWitness0).toFixed(3));

const tProve0 = performance.now();
const { proof, publicSignals } = await snarkjs.groth16.prove(ZKEY_FINAL, WTNS_OUT);
const proveMs = Number((performance.now() - tProve0).toFixed(3));

const vKey = JSON.parse(readFileSync(VKEY_PATH, "utf8"));
const tVerify0 = performance.now();
const verified = await snarkjs.groth16.verify(vKey, publicSignals, proof);
const verifyMs = Number((performance.now() - tVerify0).toFixed(3));

if (!verified) {
  throw new Error("Generated Groth16 proof failed pairing verification");
}

// Verify tampered public signal fails pairing check.
const tamperedSignals = publicSignals.slice();
tamperedSignals[2] = (BigInt(tamperedSignals[2]) + 1n).toString();
const tamperedVerified = await snarkjs.groth16.verify(vKey, tamperedSignals, proof);
if (tamperedVerified) {
  throw new Error("Tampered public signal unexpectedly passed Groth16 verification");
}

writeFileSync(PROOF_OUT, JSON.stringify(proof, null, 2) + "\n");
writeFileSync(PUBLIC_OUT, JSON.stringify(publicSignals, null, 2) + "\n");

const metrics = {
  circuit: "TornNote.circom (depth=8, pot15)",
  curve: proof.curve,
  protocol: proof.protocol,
  publicInputOrder: ["root", "batch_id", "nullifier", "txDigest"],
  selectedIndex,
  witnessLatencyMs: witnessMs,
  proveLatencyMs: proveMs,
  verifyLatencyMs: verifyMs,
  verified,
  tamperedSignalRejected: !tamperedVerified,
};
writeFileSync(METRICS_OUT, JSON.stringify(metrics, null, 2) + "\n");

console.log(JSON.stringify(metrics, null, 2));
await snarkjs.curve?.terminate?.();
if (globalThis.curve_bn128) {
  await globalThis.curve_bn128.terminate();
}
process.exit(0);
