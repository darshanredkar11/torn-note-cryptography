import { readFileSync, writeFileSync, mkdirSync, readdirSync } from "node:fs";
import path from "node:path";

const SCRIPT_DIR = new URL(".", import.meta.url).pathname;
const SHOWCASE_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = path.resolve(SHOWCASE_ROOT, "..");

function readJson(rel) {
  return JSON.parse(readFileSync(path.join(REPO_ROOT, rel), "utf8"));
}

function readText(rel) {
  return readFileSync(path.join(REPO_ROOT, rel), "utf8");
}

const golden = readJson("vectors/v1_golden.json");
const groth16Proof = readJson("pillars/01-core/proofs/groth16_proof.json");
const groth16Public = readJson("pillars/01-core/proofs/groth16_public.json");
const groth16Metrics = readJson("pillars/01-core/proofs/groth16_metrics.json");
const starkMetrics = readJson("pillars/01-core/proofs/stark_metrics.json");
const starkProof = readJson("pillars/01-core/proofs/stark_proof.json");
const verificationKey = readJson("zk/circuit/verification_key.json");
const evidenceBundle = readJson("pillars/01-core/proofs/evidence_bundle.json");
const axiomAuditRaw = readText("pillars/01-core/proofs/lean_axiom_audit.txt").trim();
const benchmarkReportV1 = readText("pillars/01-core/docs/releases/v0.1.0/SIMULATION_AND_BENCHMARK_REPORT_V0_1.md");
const benchmarkReportV2 = readText("pillars/01-core/docs/releases/v0.2.0/SIMULATION_AND_BENCHMARK_REPORT.md");
const kleinDoc = readText("pillars/02-klein-bottle/docs/KLEIN_BOTTLE_STATE_MACHINE.md");
const surgicalDoc = readText("pillars/01-core/docs/SURGICAL_LEAF_DECOY_REVOCATION.md");
const benchmarksDoc = readText("pillars/01-core/docs/BENCHMARKS.md");
const whitepaperV1 = readText("pillars/01-core/docs/releases/v0.1.0/RESEARCH_WHITEPAPER_V0_1.md");
const gaGolden = readJson("spec/v1-golden-vectors.json");

const leanDir = path.join(REPO_ROOT, "lean", "TornNoteFormal");
const leanFiles = readdirSync(leanDir).filter((f) => f.endsWith(".lean")).sort();
const theoremCount = leanFiles.reduce((acc, f) => {
  const src = readFileSync(path.join(leanDir, f), "utf8");
  return acc + (src.match(/^theorem\s+/gm)?.length ?? 0);
}, 0);

const axiomLines = [];
let currentLine = "";
for (const line of axiomAuditRaw.split("\n")) {
  if (line.startsWith("'")) {
    if (currentLine) axiomLines.push(currentLine);
    currentLine = line.trim();
  } else {
    currentLine += " " + line.trim();
  }
}
if (currentLine) axiomLines.push(currentLine);

const axiomAudits = axiomLines.map((entry) => {
  const m = entry.match(/^'([^']+)'\s+(depends on axioms:\s*\[([^\]]+)\]|does not depend on any axioms)$/);
  if (!m) {
    return { theorem: entry, axioms: [], raw: entry };
  }
  const axioms = m[3] ? m[3].split(",").map((s) => s.trim()) : [];
  return { theorem: m[1], axioms, raw: entry };
});

function extractFirst(regex, source, label) {
  const m = source.match(regex);
  if (!m) throw new Error(`Unable to extract '${label}' from markdown report`);
  return Number(m[1].replace(/,/g, ""));
}

const rustScenarios = [
  {
    id: "breach",
    name: "1. AI-Accelerated Endpoint Breach",
    assertions: 4,
    elapsedMs: extractFirst(/\| `breach` \| [^|]+ \| 4 \| `([0-9.,]+) ms`/, benchmarkReportV2, "breach ms"),
    summary: "Pre-spend master theft, MITM tamper, honest spend on shard 1, post-spend 409 conflict",
  },
  {
    id: "treasury",
    name: "2. Cross-Device No Blind Signing",
    assertions: 2,
    elapsedMs: extractFirst(/\| `treasury` \| [^|]+ \| 2 \| `([0-9.,]+) ms`/, benchmarkReportV2, "treasury ms"),
    summary: "Coordinator swaps account on Half B; verifier rejects pre-spend (commitCount=0)",
  },
  {
    id: "byzantine",
    name: "3. Rogue Issuer & Witness Fork",
    assertions: 2,
    elapsedMs: extractFirst(/\| `byzantine` \| [^|]+ \| 2 \| `([0-9.,]+) ms`/, benchmarkReportV2, "byzantine ms"),
    summary: "BatchQuotaExceeded at max_batches + WitnessError::Conflict409 under 2k > n + f",
  },
  {
    id: "wallet",
    name: "4. EUDI / VCDM 2.0 Offline & Revoke",
    assertions: 2,
    elapsedMs: extractFirst(/\| `wallet` \| [^|]+ \| 2 \| `([0-9.,]+) ms`/, benchmarkReportV2, "wallet ms"),
    summary: "Offline verification via cached C2SP tiles + RevocationEvent epoch lock",
  },
  {
    id: "storm",
    name: "5. 8-Shard Spend Storm (1,536 ops)",
    assertions: 3,
    elapsedMs: extractFirst(/\| `storm` \| [^|]+ \| 3 \| `([0-9.,]+) ms`/, benchmarkReportV2, "storm ms"),
    throughputOpsSec: extractFirst(/\*\*`([0-9.,]+) ops\/sec`\*\*\)/, benchmarkReportV2, "storm ops/sec"),
    summary: "512 spends + 512 retries + 512 409 conflicts across 8 shards + 8 RFC 9942 anchors",
  },
  {
    id: "v2-stark",
    name: "6. Curve-Free Goldilocks FRI-STARK (v0.2.0)",
    assertions: 2,
    elapsedMs: extractFirst(/\| `v2-stark` \| [^|]+ \| 2 \| `([0-9.,]+) ms`/, benchmarkReportV2, "v2-stark ms"),
    throughputOpsSec: extractFirst(/Verify avg: \*\*`[0-9.,]+ ms`\*\* \(`([0-9.,]+)\/sec`\)/, benchmarkReportV2, "v2-stark ops/sec"),
    summary: "Zero elliptic curves (Goldilocks p=2^64-2^32+1 + Poseidon2); 1.783 ms prove / 0.522 ms verify",
  },
  {
    id: "v2-pqc",
    name: "7. HybridPq (Ed25519 + SLH-DSA-SHA2-FORS)",
    assertions: 2,
    elapsedMs: extractFirst(/\| `v2-pqc` \| [^|]+ \| 2 \| `([0-9.,]+) ms`/, benchmarkReportV2, "v2-pqc ms"),
    throughputOpsSec: extractFirst(/Verify: \*\*`[0-9.,]+ ms`\*\* \(`([0-9.,]+)\/sec`\)/, benchmarkReportV2, "v2-pqc ops/sec"),
    summary: "Dual classical + hash-tree verification; forged Ed25519 still fails PQ gate",
  },
  {
    id: "v2-tripwire",
    name: "8. Tripwire Decoys & Velocity Breakers",
    assertions: 3,
    elapsedMs: extractFirst(/\| `v2-tripwire` \| [^|]+ \| 3 \| `([0-9.,]+) ms`/, benchmarkReportV2, "v2-tripwire ms"),
    summary: "Sliding-window quarantine + indistinguishable decoy triggering cross-shard BATCH_REVOKED",
  },
  {
    id: "v2-relay-wal",
    name: "9. Oblivious Relay & Persistent Shard WAL",
    assertions: 4,
    elapsedMs: extractFirst(/\| `v2-relay-wal` \| [^|]+ \| 4 \| `([0-9.,]+) ms`/, benchmarkReportV2, "v2-relay-wal ms"),
    summary: "Zero-plaintext BlindRelay routing + crash-safe SHA-256 TNWL tail truncation on restart",
  },
];

const nodeBenchmarks = {
  ed25519SignMs: extractFirst(/`node\/benchmark\.js` — Ed25519 Authorize \(`3` signatures\) \| `([0-9.,]+) ms`/, benchmarkReportV1, "ed25519SignMs"),
  ed25519SignTxSec: extractFirst(/`node\/benchmark\.js` — Ed25519 Authorize \(`3` signatures\) \| `[0-9.,]+ ms` \| `([0-9.,]+) tx\/sec`/, benchmarkReportV1, "ed25519SignTxSec"),
  ed25519VerifyMs: extractFirst(/`node\/benchmark\.js` — Ed25519 Verify \(Merkle \+ 3-of-3\) \| `([0-9.,]+) ms`/, benchmarkReportV1, "ed25519VerifyMs"),
  ed25519VerifyTxSec: extractFirst(/`node\/benchmark\.js` — Ed25519 Verify \(Merkle \+ 3-of-3\) \| `[0-9.,]+ ms` \| `([0-9.,]+) tx\/sec`/, benchmarkReportV1, "ed25519VerifyTxSec"),
  p256SignMs: extractFirst(/`node\/benchmark\.js` — P-256 Authorize \(`3` signatures\) \| `([0-9.,]+) ms`/, benchmarkReportV1, "p256SignMs"),
  p256SignTxSec: extractFirst(/`node\/benchmark\.js` — P-256 Authorize \(`3` signatures\) \| `[0-9.,]+ ms` \| `([0-9.,]+) tx\/sec`/, benchmarkReportV1, "p256SignTxSec"),
  p256VerifyMs: extractFirst(/`node\/benchmark\.js` — P-256 Verify \(Merkle \+ 3-of-3\) \| `([0-9.,]+) ms`/, benchmarkReportV1, "p256VerifyMs"),
  p256VerifyTxSec: extractFirst(/`node\/benchmark\.js` — P-256 Verify \(Merkle \+ 3-of-3\) \| `[0-9.,]+ ms` \| `([0-9.,]+) tx\/sec`/, benchmarkReportV1, "p256VerifyTxSec"),
  vaultBaselineOpsSec: extractFirst(/`identity-vault` — Baseline AES-GCM \+ Local KEK E2E \| `[0-9.,]+ ms` \| `([0-9.,]+) ops\/sec`/, benchmarkReportV1, "vaultBaselineOpsSec"),
  vaultTornNoteE2EOpsSec: extractFirst(/`identity-vault` — Torn Note 2-of-3 Full E2E \| `[0-9.,]+ ms` \| `([0-9.,]+) ops\/sec`/, benchmarkReportV1, "vaultTornNoteE2EOpsSec"),
  vaultTornNoteE2EMs: extractFirst(/`identity-vault` — Torn Note 2-of-3 Full E2E \| `([0-9.,]+) ms`/, benchmarkReportV1, "vaultTornNoteE2EMs"),
};

const javaBenchmarks = {
  singleKeyUs: extractFirst(/\| Single-key Ed25519 \|\s*([0-9.,]+)\s*\|/, whitepaperV1, "java singleKeyUs"),
  conventional3of3Us: extractFirst(/\| Conventional 3-of-3 Ed25519 \|\s*([0-9.,]+)\s*\|/, whitepaperV1, "java conventional3of3Us"),
  tornNote3of3Us: extractFirst(/\| \*\*Torn Note 3-of-3\*\* \|\s*\*\*([0-9.,]+)\*\*\s*\|/, whitepaperV1, "java tornNote3of3Us"),
  overheadUs: extractFirst(/adds only \*\*([0-9.,]+) µs\/op/, whitepaperV1, "java overheadUs"),
  overheadPct: extractFirst(/\(\+([0-9.,]+)%\)\*\* over conventional 3-of-3 Ed25519/, whitepaperV1, "java overheadPct"),
};

const kleinBottle = {
  version: "0.3.5",
  seed: "0x544F524E_00000002",
  tokenWireBytes: extractFirst(/`OpaqueSessionToken` = `([0-9,]+) B`/, kleinDoc, "klein token bytes"),
  challengeWireBytes: extractFirst(/`NextChallengeEnvelope` = `([0-9,]+) B`/, kleinDoc, "klein challenge bytes"),
  swarmRequestsExecuted: extractFirst(/`10,000` bots \$\\times\$ `11` steps \(`([0-9,]+)` requests\)/, kleinDoc, "klein swarm requests"),
  swarmThroughputReqSec: extractFirst(/\(`([0-9.,]+) req\/s`\)/, kleinDoc, "klein swarm req/s"),
  registryNullifierDelta: extractFirst(/`registry_nullifier_delta = ([0-9]+)`/, kleinDoc, "klein registry delta"),
  serverStructBytes: extractFirst(/`server_struct = ([0-9,]+) B`/, kleinDoc, "klein server struct bytes"),
  realP50Ms: extractFirst(/sigma = \+1\$: `p50=([0-9.]+) ms`/, kleinDoc, "klein real p50"),
  realP95Ms: extractFirst(/sigma = \+1\$: `p50=[0-9.]+ ms`, `p95=([0-9.]+) ms`/, kleinDoc, "klein real p95"),
  realP99Ms: extractFirst(/sigma = \+1\$: `p50=[0-9.]+ ms`, `p95=[0-9.]+ ms`, `p99=([0-9.]+) ms`/, kleinDoc, "klein real p99"),
  shadowP50Ms: extractFirst(/sigma = -1\$: `p50=([0-9.]+) ms`/, kleinDoc, "klein shadow p50"),
  shadowP95Ms: extractFirst(/sigma = -1\$: `p50=[0-9.]+ ms`, `p95=([0-9.]+) ms`/, kleinDoc, "klein shadow p95"),
  shadowP99Ms: extractFirst(/sigma = -1\$: `p50=[0-9.]+ ms`, `p95=[0-9.]+ ms`, `p99=([0-9.]+) ms`/, kleinDoc, "klein shadow p99"),
  neckDepth: extractFirst(/D_neck = ([0-9]+)/, kleinDoc, "klein d_neck"),
  botCumulativeDepth10Bytes: extractFirst(/\*\*`([0-9,]+) B`\*\* cumulative per bot/, kleinDoc, "klein bot d10 cumulative"),
  depthCurve: [
    { depth: 0, stepBytes: 416, cumulativeBytes: 416 },
    { depth: 1, stepBytes: 1184, cumulativeBytes: 1600 },
    { depth: 2, stepBytes: 2208, cumulativeBytes: 3808 },
    { depth: 3, stepBytes: 3744, cumulativeBytes: 7552 },
    { depth: 4, stepBytes: 6304, cumulativeBytes: 13856 },
    { depth: 5, stepBytes: 10912, cumulativeBytes: 24768 },
    { depth: 6, stepBytes: 11424, cumulativeBytes: 36192 },
    { depth: 7, stepBytes: 11936, cumulativeBytes: 48128 },
    { depth: 8, stepBytes: 12448, cumulativeBytes: 60576 },
    { depth: 9, stepBytes: 12960, cumulativeBytes: 73536 },
    { depth: 10, stepBytes: 13472, cumulativeBytes: 87008 },
  ],
};

const artifacts = {
  version: "1.0.0",
  generatedAt: new Date().toISOString(),
  goldenVector: {
    version: golden.version,
    emptyLeafHex: golden.emptyLeafHex,
    core: {
      noteCount: golden.core.noteCount,
      expectedDepth: golden.core.expectedDepth,
      selectedIndex: golden.core.selectedIndex,
      rootHex: golden.core.rootHex,
      txDigestHex: golden.core.txDigestHex,
      transactionUtf8: golden.core.transactionUtf8,
      masterSpkiHex: golden.core.master.spkiHex,
    },
    walletV1: {
      transactionId: golden.walletV1.transactionId,
      actionType: golden.walletV1.actionType,
      targetId: golden.walletV1.targetId,
      transactionDigestHex: golden.walletV1.transactionDigestHex,
      noteAuthorizationDigestHex: golden.walletV1.noteAuthorizationDigestHex,
      boundAuthorizationDigestHex: golden.walletV1.boundAuthorizationDigestHex,
      idempotencyKey: golden.walletV1.idempotencyKey,
    },
    zkReference: {
      batchIdUtf8: golden.zkReference.batchIdUtf8,
      nullifierHex: golden.zkReference.nullifierHex,
    },
  },
  lean: {
    version: "v4.36.0",
    lakeJobs: 30,
    sorryCount: 0,
    theoremCount,
    modules: [
      "Merkle.lean",
      "Authorization.lean",
      "SpendStateMachine.lean",
      "ZKRelation.lean",
      "ShamirGF256.lean",
      "TrustLog.lean",
      "CurveFreeZKRelation.lean",
      "TripwireRevocation.lean",
      "VelocityPolicy.lean",
      "KleinBottle.lean",
      "PasswordlessAdapter.lean",
      "SurgicalRevocation.lean",
      "EntangledMesh.lean",
    ],
    axiomAudits,
  },
  rustWorkspace: {
    crates: 11,
    testsPassed: 91,
  },
  hashNative: {
    k16: {
      capCoseBytes: 535,
      spendCborBytes: 424,
      enrollUs: 107.5,
      proveIssueUs: 56.22,
      verifySpendUs: 163.65,
    },
    k1024: {
      capCoseBytes: 727,
      spendCborBytes: 795,
      enrollUs: 1354.1,
      proveIssueUs: 67.84,
      verifySpendUs: 215.36,
    },
  },
  e2eSuite: {
    passed: 9,
    total: 9,
    elapsedMs: 946.33,
    mcpGuardLatencyMs: 1.372,
  },
  stark: {
    version: starkProof.version,
    field: starkProof.field,
    hash: starkProof.hash,
    friSecurityBits: starkMetrics.fri_conjectured_security_bits ?? 130,
    ellipticCurves: starkMetrics.elliptic_curves,
    proveAvgMs: starkMetrics.prove_avg_ms,
    verifyAvgMs: starkMetrics.verify_avg_ms,
    proofJsonBytes: starkMetrics.proof_json_bytes,
    nullifierHex: starkMetrics.nullifier_hex,
    batchNoteCount: starkProof.batch_note_count,
    selectedIndex: starkProof.selected_index,
  },
  zk: {
    deprecatedNote: "Superseded by curve-free Goldilocks Poseidon2 STARK in v0.2.0; retained as v0.1.0 differential baseline.",
    circuit: groth16Metrics.circuit,
    curve: groth16Metrics.curve,
    protocol: groth16Metrics.protocol,
    nonLinearConstraints: 16671,
    linearConstraints: 4944,
    publicInputs: verificationKey.nPublic,
    privateInputs: 22,
    wires: 21622,
    witnessLatencyMs: groth16Metrics.witnessLatencyMs,
    proveLatencyMs: groth16Metrics.proveLatencyMs,
    verifyWarmMs: groth16Metrics.verifyLatencyMs,
    verifyColdMs: extractFirst(/\*\*Groth16 Verification \(cold standalone `--verify-only`\)\*\* \| `npm run verify-proof` \|\s*\*\*`([0-9.,]+) ms`\*\*/, benchmarkReportV1, "groth16 cold ms"),
    tamperedSignalRejected: groth16Metrics.tamperedSignalRejected,
    publicInputOrder: groth16Metrics.publicInputOrder,
    publicSignals: groth16Public,
    proofPreview: {
      pi_a: groth16Proof.pi_a.slice(0, 2),
      pi_c: groth16Proof.pi_c.slice(0, 2),
      vkAlpha1: verificationKey.vk_alpha_1.slice(0, 2),
    },
  },
  evidenceBundle: {
    bundleVersion: evidenceBundle.bundle_version,
    pqWitnessScheme: evidenceBundle.pq_witness_scheme ?? "XMSS-MT-SHA2-FORS-H16",
    origin: evidenceBundle.origin,
    nonce: evidenceBundle.nonce,
    aud: evidenceBundle.aud,
    rootDid: evidenceBundle.root_did,
    delegateDid: evidenceBundle.delegate_did,
    holderDid: evidenceBundle.holder_did,
    witnessPolicy: {
      n: evidenceBundle.witness_policy.witnesses.length,
      k: evidenceBundle.witness_policy.quorum_k,
      f: evidenceBundle.witness_policy.max_byzantine_f,
      maxCheckpointAgeMs: evidenceBundle.witness_policy.max_checkpoint_age_ms,
      witnessSigners: evidenceBundle.witness_signers,
    },
    checkpointTreeSize: evidenceBundle.checkpoint_tree_size,
    checkpointRootHex: evidenceBundle.checkpoint_root_hex,
    numShards: evidenceBundle.num_shards,
    spendReceipt: {
      registryId: evidenceBundle.spend_receipt.registry_id,
      shardId: evidenceBundle.spend_receipt.shard_id,
      shardEpoch: evidenceBundle.spend_receipt.shard_epoch,
      etaHex: Buffer.from(evidenceBundle.spend_receipt.eta).toString("hex"),
      txDigestHex: Buffer.from(evidenceBundle.spend_receipt.tx_digest).toString("hex"),
      batchId: evidenceBundle.spend_receipt.batch_id,
    },
    anchor: {
      leafIndex: evidenceBundle.anchor_receipt.leaf_index,
      shardId: evidenceBundle.anchor_receipt.anchor.shard_id,
      epoch: evidenceBundle.anchor_receipt.anchor.epoch,
      nullifierCount: evidenceBundle.anchor_receipt.anchor.nullifier_count,
      nullifierRootHex: Buffer.from(evidenceBundle.anchor_receipt.anchor.nullifier_root).toString("hex"),
    },
    decodedHeaders: evidenceBundle.decoded_headers,
    offlineVerifyReleaseMs: extractFirst(/--verify-only` \| `all_checks_passed: true`, \*\*`([0-9.,]+) ms`\*\*/, benchmarkReportV2, "offline verify release ms"),
  },
  benchmarks: {
    rustScenarios,
    node: nodeBenchmarks,
    java: javaBenchmarks,
  },
  kleinBottle,
  passwordlessAdapter: {
    version: "0.4.0",
    seed: "0x544f524e00000004",
    coseVpBytes: extractFirst(/COSE `AuthorizationVp` Input\*\* \| `([0-9,]+) B`/, benchmarksDoc, "adapter cose vp"),
    accessTokenB64uBytes: extractFirst(/Issued `access_token` \(`b64url`\)\*\* \| \*\*`([0-9,]+) B`/, benchmarksDoc, "adapter access_token"),
    nextChallengeB64uBytes: extractFirst(/Issued `next_challenge` \(`b64url`\)\*\* \| `([0-9,]+) B`/, benchmarksDoc, "adapter next_challenge"),
    tokenRealP50Ms: extractFirst(/POST \/v1\/oauth\/token` \(`500` vs `500`\)\*\* \| `p50=([0-9.]+) ms`/, benchmarksDoc, "adp tok +1 p50"),
    tokenRealP95Ms: extractFirst(/POST \/v1\/oauth\/token` \(`500` vs `500`\)\*\* \| `p50=[0-9.]+ ms`, `p95=([0-9.]+) ms`/, benchmarksDoc, "adp tok +1 p95"),
    tokenRealP99Ms: extractFirst(/POST \/v1\/oauth\/token` \(`500` vs `500`\)\*\* \| `p50=[0-9.]+ ms`, `p95=[0-9.]+ ms`, `p99=([0-9.]+) ms`/, benchmarksDoc, "adp tok +1 p99"),
    tokenShadowP50Ms: extractFirst(/POST \/v1\/oauth\/token`.*?\| `p50=([0-9.]+) ms`, `p95=6\.398/, benchmarksDoc, "adp tok -1 p50"),
    tokenShadowP95Ms: extractFirst(/`p95=(6\.398) ms`/, benchmarksDoc, "adp tok -1 p95"),
    tokenShadowP99Ms: extractFirst(/`p99=(6\.940) ms`/, benchmarksDoc, "adp tok -1 p99"),
    tokenCombinedReqSec: extractFirst(/\*\*`([0-9.,]+) req\/s`\*\* combined/, benchmarksDoc, "adp tok req/s"),
    introspectRealP50Ms: extractFirst(/POST \/v1\/oauth\/introspect` \(`500` vs `500`\)\*\* \| `p50=([0-9.]+) ms`/, benchmarksDoc, "adp intro +1 p50"),
    introspectRealP95Ms: extractFirst(/POST \/v1\/oauth\/introspect` \(`500` vs `500`\)\*\* \| `p50=[0-9.]+ ms`, `p95=([0-9.]+) ms`/, benchmarksDoc, "adp intro +1 p95"),
    introspectShadowP50Ms: extractFirst(/`p50=(0\.007) ms`, `p95=0\.007 ms`/, benchmarksDoc, "adp intro -1 p50"),
    introspectShadowP95Ms: extractFirst(/`p50=0\.007 ms`, `p95=(0\.007) ms`/, benchmarksDoc, "adp intro -1 p95"),
    introspectReqSec: extractFirst(/\*\*`(165,729\.824) req\/s`\*\*/, benchmarksDoc, "adp intro req/s"),
    shadowNullifierDelta: 0,
    shadowSessionDelta: 0,
  },
  hardeningV020: {
    seed: "0x544F524E_00000001",
    gate1PrecomputeUs: extractFirst(/`([0-9.]+) us` ratchet/, benchmarksDoc, "v02 gate1 us"),
    gate2RolloverOpsSec: extractFirst(/\*\*`([0-9.,]+) ops\/s`\*\*, `0` boundary replays/, benchmarksDoc, "v02 gate2 ops/s"),
    gate2PeakRetained: 64,
    gate3GossipConvergenceMs: extractFirst(/Converged in \*\*`([0-9.]+) ms`\*\*/, benchmarksDoc, "v02 gate3 ms"),
    gate5MutatedRejected: 3,
  },
  plonky3Scaling: {
    seed: "0x544F524E_00000001",
    rows: [
      { horizon: "Ratchet t = 1", hash: "SHAKE256", proveMs: 1.454, verifyMs: 1.359, ramKb: 125, coseBytes: 111642 },
      { horizon: "Ratchet t = 1", hash: "BLAKE3", proveMs: 0.907, verifyMs: 1.195, ramKb: 125, coseBytes: 112227 },
      { horizon: "Ratchet t = 100", hash: "SHAKE256", proveMs: 6.09, verifyMs: 1.908, ramKb: 1000, coseBytes: 145641 },
      { horizon: "Ratchet t = 100", hash: "BLAKE3", proveMs: 2.407, verifyMs: 1.618, ramKb: 1000, coseBytes: 148263 },
      { horizon: "Ratchet t = 365", hash: "SHAKE256", proveMs: 22.413, verifyMs: 2.849, ramKb: 4000, coseBytes: 186983 },
      { horizon: "Ratchet t = 365", hash: "BLAKE3", proveMs: 7.543, verifyMs: 2.101, ramKb: 4000, coseBytes: 184713 },
      { horizon: "O(1) Folded (t = 1..365)", hash: "SHAKE256", proveMs: 1.432, verifyMs: 2.715, ramKb: 124, coseBytes: 218565, foldMs: 1.339 },
      { horizon: "O(1) Folded (t = 1..365)", hash: "BLAKE3", proveMs: 0.897, verifyMs: 2.279, ramKb: 124, coseBytes: 218646, foldMs: 0.849 },
    ],
  },
  surgicalRevocation: {
    version: "0.5.0",
    seed: "0x544F524E_00000005",
    totalDecoysProcessed: extractFirst(/`([0-9,]+)` decoys processed/, surgicalDoc, "surgical total"),
    retainedBuckets: extractFirst(/retained `([0-9,]+)` buckets/, surgicalDoc, "surgical buckets"),
    retainedLeaves: extractFirst(/\(`([0-9,]+)` leaves/, surgicalDoc, "surgical leaves"),
    retainedHeapBytes: extractFirst(/`([0-9,]+) B`\)/, surgicalDoc, "surgical heap"),
    healthySiblingsPassed: extractFirst(/all `([0-9]+)\/9` healthy siblings/, surgicalDoc, "surgical siblings"),
    healthyP50Ms: extractFirst(/healthy `\+1` `p50=([0-9.]+) ms`/, surgicalDoc, "surgical healthy p50"),
    healthyP95Ms: extractFirst(/healthy `\+1` `p50=[0-9.]+ ms` \(`p95=([0-9.]+) ms`\)/, surgicalDoc, "surgical healthy p95"),
    decoyedP50Ms: extractFirst(/decoyed `-1` `p50=([0-9.]+) ms`/, surgicalDoc, "surgical decoyed p50"),
    decoyedP95Ms: extractFirst(/decoyed `-1` `p50=[0-9.]+ ms` \(`p95=([0-9.]+) ms`\)/, surgicalDoc, "surgical decoyed p95"),
  },
  entangledMesh: {
    version: "0.6.0",
    seed: "0x544F524E_00000006",
    identicalSyncBytes: extractFirst(/Fast Path \(`500` checks\):\*\* \*\*`([0-9,]+) B` wire/, benchmarksDoc, "mesh identical bytes"),
    identicalSyncUs: extractFirst(/Fast Path \(`500` checks\):\*\* \*\*`0 B` wire transfer\*\*, avg \*\*`([0-9.]+) us`\*\*/, benchmarksDoc, "mesh identical us"),
    delta1000SyncMs: extractFirst(/dirty nullifiers\):\*\* Converged `psi_a == psi_b` in \*\*`([0-9.]+) ms`\*\*/, benchmarksDoc, "mesh 1000 delta ms"),
    delta1000WireBytes: extractFirst(/dirty nullifiers\):\*\* Converged `psi_a == psi_b` in \*\*`[0-9.]+ ms`\*\* \(`([0-9,]+) B` wire/, benchmarksDoc, "mesh 1000 wire bytes"),
    coldHydrationMs: extractFirst(/Hydration \(`3` active epochs .*?\):\*\* Converged in \*\*`([0-9.]+) ms`\*\*/, benchmarksDoc, "mesh hydration ms"),
    coldHydrationBytes: extractFirst(/Hydration \(`3` active epochs .*?\):\*\* Converged in \*\*`[0-9.]+ ms`\*\* \(`([0-9,]+) B` wire/, benchmarksDoc, "mesh hydration bytes"),
    serverShadowReqSec: extractFirst(/Shadow Absorption \(`5,000` requests\):\*\* \*\*`([0-9,]+) req\/s`\*\*/, benchmarksDoc, "server shadow req/s"),
  },
  gaReleaseV1: {
    version: "1.0.0",
    seed: gaGolden.seed_hex,
    blake3VpBytes: gaGolden.blake3.authorization_vp_cose_hex.length / 2,
    shake256VpBytes: gaGolden.shake256.authorization_vp_cose_hex.length / 2,
    accessTokenB64uBytes: gaGolden.blake3.access_token_b64u.length,
    nextChallengeB64uBytes: gaGolden.blake3.next_challenge_b64u.length,
    opaqueTokenCborBytes: gaGolden.blake3.opaque_token_cbor_bytes,
    nextChallengeCborBytes: gaGolden.blake3.next_challenge_cbor_bytes,
    tMax: gaGolden.t_max,
    maxK: gaGolden.max_k,
  },
};

mkdirSync(path.join(SHOWCASE_ROOT, "lib"), { recursive: true });
mkdirSync(path.join(SHOWCASE_ROOT, "public"), { recursive: true });

const payload = JSON.stringify(artifacts, null, 2) + "\n";
writeFileSync(path.join(SHOWCASE_ROOT, "lib", "artifacts.json"), payload);
writeFileSync(path.join(SHOWCASE_ROOT, "public", "artifacts.json"), payload);

console.log(`Generated v1.0.0 GA showcase/lib/artifacts.json and showcase/public/artifacts.json (${payload.length} bytes, ${theoremCount} Lean theorems)`);
