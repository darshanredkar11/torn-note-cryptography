import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";

const ROOT = new URL(".", import.meta.url).pathname;
const BUILD = path.join(ROOT, "build");
const R1CS = path.join(BUILD, "TornNote.r1cs");
const SNARKJS = path.join(ROOT, "node_modules", "snarkjs", "build", "cli.cjs");

const PTAU_0 = path.join(BUILD, "pot15_0000.ptau");
const PTAU_1 = path.join(BUILD, "pot15_0001.ptau");
const PTAU_FINAL = path.join(BUILD, "pot15_final.ptau");
const ZKEY_0 = path.join(BUILD, "torn_note_0000.zkey");
const ZKEY_FINAL = path.join(BUILD, "torn_note_final.zkey");
const VKEY = path.join(ROOT, "verification_key.json");

function runSnarkjs(args, label) {
  const t0 = performance.now();
  execFileSync(process.execPath, [SNARKJS, ...args], { stdio: "inherit" });
  const elapsed = (performance.now() - t0).toFixed(1);
  console.log(`[setup-groth16] ${label} completed in ${elapsed} ms`);
}

if (!existsSync(BUILD)) {
  mkdirSync(BUILD, { recursive: true });
}
if (!existsSync(R1CS)) {
  throw new Error(
    `Missing ${R1CS}. Run circom TornNote.circom --r1cs --wasm --sym --inspect --sanity_check 2 --output build -l node_modules first.`
  );
}

const totalStart = performance.now();

if (!existsSync(PTAU_FINAL)) {
  runSnarkjs(["powersoftau", "new", "bn128", "15", PTAU_0], "powersoftau new bn128 15");
  runSnarkjs(
    ["powersoftau", "contribute", PTAU_0, PTAU_1, "--name=torn-note-pot15", "-e=torn-note-deterministic-phase1-entropy-v0.1.0"],
    "powersoftau contribute"
  );
  runSnarkjs(["powersoftau", "prepare", "phase2", PTAU_1, PTAU_FINAL], "powersoftau prepare phase2");
} else {
  console.log(`[setup-groth16] Reusing existing ${PTAU_FINAL}`);
}

runSnarkjs(["groth16", "setup", R1CS, PTAU_FINAL, ZKEY_0], "groth16 setup");
runSnarkjs(
  ["zkey", "contribute", ZKEY_0, ZKEY_FINAL, "--name=torn-note-phase2", "-e=torn-note-deterministic-phase2-entropy-v0.1.0"],
  "zkey contribute"
);
runSnarkjs(["zkey", "export", "verificationkey", ZKEY_FINAL, VKEY], "zkey export verificationkey");

const totalMs = (performance.now() - totalStart).toFixed(1);
console.log(`[setup-groth16] Verification key exported to ${VKEY} (total ${totalMs} ms)`);
