"use client";

import { useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  ArrowDown, ArrowRight, ArrowUpRight, Check, CheckCircle2, Fingerprint,
  LockKeyhole, RefreshCw, ShieldCheck, ShieldX, Wallet, X,
} from "lucide-react";

import { ProtocolDiagram } from "@/components/protocol-diagram";
import { KleinBottleSection } from "@/components/klein-bottle-section";
import { InteractiveSandboxes } from "@/components/interactive-sandboxes";
import { UseCasesAndBenchmarks } from "@/components/usecases-and-benchmarks";
import artifacts from "@/lib/artifacts.json";

const rise = {
  hidden: { opacity: 0, y: 28 },
  visible: { opacity: 1, y: 0, transition: { duration: 0.7, ease: [0.22, 1, 0.36, 1] as const } },
};

const stages = [
  { number: "01", title: "An issuer creates a finite set", copy: "A trusted issuer prepares a batch of authorization notes and commits to that inventory. Think of it like issuing a limited number of secure, single-use passes.", label: "ISSUE", color: "mint" },
  { number: "02", title: "A wallet holds a note", copy: "An authorized person or system receives a note with its own proof requirements. The note is not a password to reuse everywhere.", label: "HOLD", color: "blue" },
  { number: "03", title: "A real action needs approval", copy: "The request is made specific: which supplier, which destination account, which amount or operation. The proof is tied to that exact intent.", label: "BIND", color: "violet" },
  { number: "04", title: "The verifier checks it, then spends it", copy: "The verifier checks issuer provenance, note integrity, required signatures and the exact transaction. A successful note is consumed so it cannot authorize the same action again.", label: "VERIFY · SPEND", color: "gold" },
];

const attacks = [
  { id: "replay", title: "Replay an old approval", attempt: "Someone copies a previously accepted note and submits it again.", result: "Already spent (409 Conflict)", detail: "The deterministic sharded nullifier registry maps eta = H(sk_leaf || batch_id || tx_digest) onto a persistent shard and enforces commitCount <= 1, rejecting any duplicate spend.", icon: RefreshCw },
  { id: "change", title: "Change the bank account", attempt: "A valid approval was for account ending 4821. An attacker swaps in account 9137.", result: "Transaction mismatch", detail: "Master and leaf proofs—along with batch_id and WebAuthn clientDataJSON—must bind to the exact same canonical transaction digest D_tx.", icon: Wallet },
  { id: "forge", title: "Invent a fake note", attempt: "An attacker creates a note-shaped object that was never issued.", result: "No issuer proof", detail: "Verifiers check the RFC 9942 witnessed transparency receipt, root-anchored DelegationVc, BatchManifestVc, and the EMPTY_LEAF-padded SHA-256 Merkle inclusion proof.", icon: ShieldX },
  { id: "split", title: "Split-view log or over-quota issuer", attempt: "A compromised delegate mints beyond max_batches/max_note_count or serves a forked log.", result: "Quorum & quota rejected", detail: "RFC 9943 witnessed checkpoints require strict quorum (2k > n + f) across independent witnesses, while delegation policy enforces max_note_count and max_batches invariants.", icon: ShieldX },
];

const scenarios = [
  {
    id: "v2-tripwire",
    short: "01 · Tripwire",
    title: "v0.2.0 Tripwire Self-Destruct & Velocity Circuit Breaker",
    summary: "Compromised delegate attempts burst issuance then replays a scraped batch dump hitting an indistinguishable decoy leaf.",
    metric: "24.585 ms · Cross-Shard Kill",
    cmd: "./simulations/run_simulations.sh --scenario v2-tripwire",
    steps: [
      { label: "01", title: "VelocityPolicy enforces sliding window", detail: "Compromised KMS bursts past max_notes_per_window / quarantine cooldown inside RFC 9943 TrustLog.", outcome: "Quarantine blocked", status: "block" as const },
      { label: "02", title: "Attacker spends scraped decoy leaf", detail: "Indistinguishable tripwire commitment inside BatchManifest matches nullifier probe on Shard k.", outcome: "Trapdoor triggered", status: "block" as const },
      { label: "03", title: "Atomic BATCH_REVOKED across all shards", detail: "NullifierRegistry revokes batch_id across all 8 shards & emits RevocationEvent into TrustLog.", outcome: "All notes killed", status: "allow" as const },
    ],
  },
  {
    id: "v2-stark",
    short: "02 · PQ STARK",
    title: "v0.2.0 Curve-Free Goldilocks STARK & HybridPq Chain",
    summary: "Zero-curve Poseidon2 Goldilocks FRI-STARK proof (0.522 ms verify) paired with Ed25519 + SLH-DSA-SHA2-FORS witness signatures.",
    metric: "1.783 ms prove · 0.522 ms verify",
    cmd: "./simulations/run_simulations.sh --scenario v2-stark",
    steps: [
      { label: "01", title: "Symmetric Poseidon2 Goldilocks key derivation", detail: "Derives K_N and batch-scoped eta over p = 2^64 - 2^32 + 1 with zero elliptic curves.", outcome: "0 curves used", status: "allow" as const },
      { label: "02", title: "16-query SHA-256 FRI-STARK prove & verify", detail: "Transparent Merkle-IOP checks canonical limbs < p, non-tripwire status, and D_tx binding.", outcome: "Verified 0.522 ms", status: "allow" as const },
      { label: "03", title: "Simulated Shor Ed25519 break blocked by PQ gate", detail: "Even with forged Ed25519 signature bytes, HybridPq rejects missing/tampered SLH-DSA-SHA2-FORS proof.", outcome: "InvalidPqSignature", status: "block" as const },
    ],
  },
  {
    id: "breach",
    short: "03 · Breach",
    title: "AI-Accelerated Endpoint Breach",
    summary: "Malware scrapes host A (master) pre-spend, tampers tx_digest on the wire, then scrapes hosts B & C post-spend.",
    metric: "15.013 ms · 4 assertions",
    cmd: "./simulations/run_simulations.sh --scenario breach",
    steps: [
      { label: "01", title: "Pre-spend master key exfiltration", detail: "Host A malware attempts spend using stolen master key + zeroed A/B proofs.", outcome: "InvalidInnerProof", status: "block" as const },
      { label: "02", title: "MITM destination & amount tamper", detail: "Network attacker swaps ACCT-4821 -> EVIL-9137 on wire without re-signing leaf keys.", outcome: "Sig mismatch", status: "block" as const },
      { label: "03", title: "Honest 3-of-3 OpenID4VP commit", detail: "Clean approval consumes eta atomically on deterministic NullifierRegistry shard 1/4.", outcome: "SpendReceipt issued", status: "allow" as const },
      { label: "04", title: "Post-spend (skA, skB) scrape replay", detail: "Attacker scrapes hosts B & C after commit and re-signs a drain tx with the same note.", outcome: "409 DoubleSpendConflict", status: "block" as const },
    ],
  },
  {
    id: "treasury",
    short: "04 · Treasury",
    title: "Cross-Device \"No Blind Signing\" & BlindRelay",
    summary: "Compromised coordinator substitutes US89-ATTACKER-9137 on Half B while BlindRelay isolates plaintext from transport.",
    metric: "5.424 ms · commitCount=0",
    cmd: "./simulations/run_simulations.sh --scenario treasury",
    steps: [
      { label: "01", title: "Half A inspects canonical wire envelope", detail: "Signs canonical digest binding US89-SUPPLIER-4821 for $2,500,000 USD.", outcome: "Half A valid", status: "allow" as const },
      { label: "02", title: "Coordinator swaps account for Half B", detail: "Device B checks CanonicalTxPreview or produces divergent digest signature.", outcome: "BlindSigningMismatch", status: "block" as const },
      { label: "03", title: "Verifier rejects mismatched digest pre-spend", detail: "3-of-3 verification fails before touching persistent ShardWal.", outcome: "Rejected (commit=0)", status: "block" as const },
    ],
  },
  {
    id: "byzantine",
    short: "05 · Quorum",
    title: "Rogue Issuer & Byzantine Witness Fork",
    summary: "Tier 1 issuer attempts batch_seq == max_batches and f=1 Byzantine witness tries co-signing a conflicting tree root.",
    metric: "4.233 ms · 2k=6 > n+f=5",
    cmd: "./simulations/run_simulations.sh --scenario byzantine",
    steps: [
      { label: "01", title: "Admit legal batch_seq 0 and 1", detail: "DelegationCert permits max_batches=2, max_note_count=4; both witnessed by quorum k=3.", outcome: "RFC 9942 OK", status: "allow" as const },
      { label: "02", title: "Rogue mint batch_seq = 2 (over quota)", detail: "RFC 9943 TrustLog policy rejects batch exceeding max_batches before Merkle append.", outcome: "BatchQuotaExceeded", status: "block" as const },
      { label: "03", title: "Byzantine witness f=1 checkpoint fork", detail: "Equivocating checkpoint at same tree_size with mutated root_hash submitted to witness.", outcome: "409 Conflict409", status: "block" as const },
    ],
  },
  {
    id: "storm",
    short: "06 · Storm & WAL",
    title: "8-Shard Concurrent Spend Storm (1,536 Ops)",
    summary: "8 parallel worker threads issue 512 spends, 512 retries, and 512 double-spend races backed by persistent ShardWal + TrustLog anchors.",
    metric: "120,351.8 ops/sec · 38.739 ms",
    cmd: "./simulations/run_simulations.sh --scenario storm",
    steps: [
      { label: "01", title: "512 parallel atomic commits across 8 shards", detail: "Deterministic shard_id = u32_be(eta[0..4]) % 8 distributes spends across all 8 shards.", outcome: "512 SpendReceipts", status: "allow" as const },
      { label: "02", title: "512 idempotent retry verifications", detail: "Same (eta, tx_digest) returns byte-identical SpendReceipt with commitCount <= 1.", outcome: "512 Idempotent", status: "allow" as const },
      { label: "03", title: "512 concurrent double-spend races", detail: "Mutated tx_digest on spent eta is deterministically rejected across all workers.", outcome: "512x 409 Conflict", status: "block" as const },
      { label: "04", title: "Anchor all 8 shard epoch roots into TrustLog", detail: "Each shard emits SpendBatchAnchor verified via RFC 9942 witnessed COSE receipt.", outcome: "8/8 Anchored", status: "allow" as const },
    ],
  },
];

const proofArtifacts = [
  {
    id: "stark",
    tab: "stark_proof.json (v0.2.0)",
    status: `VERIFIED STARK · ${artifacts.stark.verifyAvgMs} ms warm / 0 elliptic curves`,
    cmd: "cd rust && cargo run --offline --release --bin generate_and_verify_proofs -- --v2-stark --verify-only",
    excerpt: `{
  "version": "v0.2.0",
  "field": "Goldilocks (p = 2^64 - 2^32 + 1)",
  "hash": "Poseidon2-8x64 + SHA-256 FRI Merkle-IOP",
  "elliptic_curves": 0,
  "prove_avg_ms": ${artifacts.stark.proveAvgMs},
  "verify_avg_ms": ${artifacts.stark.verifyAvgMs},
  "proof_json_bytes": ${artifacts.stark.proofJsonBytes},
  "nullifier_hex": "${artifacts.stark.nullifierHex}",
  "verified": true
}`,
  },
  {
    id: "bundle",
    tab: "evidence_bundle.json",
    status: `VERIFIED OFFLINE · ${artifacts.evidenceBundle.offlineVerifyReleaseMs} ms (--release)`,
    cmd: "cd rust && cargo run --offline --release --bin generate_and_verify_proofs -- --verify-only",
    excerpt: `{
  "bundle_version": "torn-note-evidence-v0.1.0",
  "origin": "torn-note.example/v0.1.0-proof-bundle",
  "quorum": "2*3 = 6 > 4 + 1 = 5 (4 witnesses, k=3, f=1)",
  "root_did": "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX",
  "checkpoint_tree_size": 3,
  "checkpoint_root_hex": "dbf8bf3e3d90922d371ac95dc27d8fc3c35754f248b85ea07075e9ee2ee485c3",
  "spend_receipt": {
    "shard_id": 1,
    "num_shards": 8,
    "eta_hex": "33d9ef19537fdb8c4ceceec6d36b5bb982e5147401e3ceea9104f68fddb5a81f"
  },
  "checks": [
    "WitnessPolicy + DelegationVc + BatchManifestVc RFC 9942 COSE receipts",
    "AuthorizationVp + Track 1 Merkle (depth 2) + 3-of-3 Ed25519",
    "Shard 1/8 SpendReceipt + SpendBatchAnchor receipt verified"
  ]
}`,
  },
  {
    id: "lean",
    tab: "lean_axiom_audit.txt",
    status: `0 sorryAx · ${artifacts.lean.lakeJobs} JOBS · ${artifacts.lean.modules.length} MODULES`,
    cmd: "cd lean && lake clean && lake build",
    excerpt: `'TornNoteFormal.Merkle.encodeTuple_injective'            -> [propext, Classical.choice, Quot.sound]
'TornNoteFormal.Merkle.odd_leaf_duplication_root_collision' -> [propext, Quot.sound]
'TornNoteFormal.Authorization.strict_subset_insufficiency' -> [propext, Classical.choice, Quot.sound]
'TornNoteFormal.SpendStateMachine.reachable_store_invariant' -> [propext, Quot.sound]
'TornNoteFormal.TrustLog.witness_quorum_anti_equivocation' -> [propext, Classical.choice, Quot.sound]
'TornNoteFormal.TrustLog.delegation_quota_invariant'     -> [propext, Classical.choice, Quot.sound]
'TornNoteFormal.CurveFreeZKRelation.nullifier_binds_secrets_pq' -> NO AXIOMS
'TornNoteFormal.CurveFreeZKRelation.curve_free_relation_rejects_tripwire' -> [propext, Quot.sound]
'TornNoteFormal.TripwireRevocation.tripwire_spend_revokes_batch' -> [propext, Classical.choice, Quot.sound]
'TornNoteFormal.VelocityPolicy.velocity_bound_invariant' -> [propext, Classical.choice, Quot.sound]
'TornNoteFormal.KleinBottle.shadow_is_absorbing'           -> [propext, Classical.choice, Quot.sound]
'TornNoteFormal.KleinBottle.shadow_zero_registry_pollution' -> [propext]
'TornNoteFormal.KleinBottle.real_single_spend_conservation' -> [propext, Classical.choice, Quot.sound]
'TornNoteFormal.KleinBottle.neck_revocation_termination'   -> [propext, Classical.choice, Quot.sound]`,
  },
  {
    id: "groth16",
    tab: "groth16 (v0.1.0 legacy)",
    status: `DEPRECATED v0.1.0 BASELINE · ${artifacts.zk.verifyWarmMs} ms warm`,
    cmd: "cd zk/circuit && npm run verify-proof",
    excerpt: `{
  "note": "Superseded in v0.2.0 by Goldilocks Poseidon2 FRI-STARK (0 curves).",
  "circuit": "TornNote.circom (depth=8, pot15)",
  "curve": "bn128",
  "witnessLatencyMs": ${artifacts.zk.witnessLatencyMs},
  "proveLatencyMs": ${artifacts.zk.proveLatencyMs},
  "verifyLatencyMs": ${artifacts.zk.verifyWarmMs},
  "tamperedSignalRejected": true
}`,
  },
];

function NoteGlyph({ small = false }: { small?: boolean }) {
  return (
    <svg viewBox="0 0 120 148" className={small ? "note-glyph small" : "note-glyph"} fill="none" aria-hidden="true">
      <path d="M13 8H107V43L96 53L107 63V139H13V105L24 95L13 85V8Z" fill="url(#paper)" stroke="currentColor" strokeWidth="1.5" />
      <path d="M24 27H96M24 117H96" stroke="currentColor" strokeOpacity=".22" strokeDasharray="3 4" />
      <path d="M43 57L57 73L43 89M77 57L63 73L77 89" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="60" cy="73" r="29" stroke="currentColor" strokeOpacity=".25" />
      <defs><linearGradient id="paper" x1="13" y1="8" x2="107" y2="139" gradientUnits="userSpaceOnUse"><stop stopColor="#D9FFF2"/><stop offset="1" stopColor="#91CDBD"/></linearGradient></defs>
    </svg>
  );
}

function HeroAnimation() {
  return (
    <div className="story-hero-art" aria-label="Illustration of a one-time authorization note moving through verification">
      <div className="art-orbit orbit-one" /><div className="art-orbit orbit-two" />
      <motion.div className="art-passkey" animate={{ y: [0, -8, 0] }} transition={{ duration: 5, repeat: Infinity, ease: "easeInOut" }}>
        <Fingerprint size={23} /><span>IDENTITY</span><strong>It's you</strong>
      </motion.div>
      <motion.div className="art-note" initial={{ opacity: 0, scale: .82, rotate: -9 }} animate={{ opacity: 1, scale: 1, rotate: 4 }} transition={{ duration: 1, delay: .25, type: "spring", stiffness: 90 }}>
        <NoteGlyph />
        <span className="art-note-tag">ONE-TIME NOTE</span>
        <strong>AUTHORIZATION</strong>
        <small>Issued · Bound · Verifiable</small>
      </motion.div>
      <motion.div className="art-verifier" animate={{ y: [0, 8, 0] }} transition={{ duration: 5, delay: 1, repeat: Infinity, ease: "easeInOut" }}>
        <ShieldCheck size={22} /><span>VERIFIER</span><strong>Check the action</strong>
      </motion.div>
      <motion.div className="art-particle particle-a" animate={{ x: [0, 38, 0], y: [0, -18, 0], opacity: [.2, 1, .2] }} transition={{ duration: 4, repeat: Infinity }} />
      <motion.div className="art-particle particle-b" animate={{ x: [0, -28, 0], y: [0, 22, 0], opacity: [.2, 1, .2] }} transition={{ duration: 5, repeat: Infinity }} />
      <div className="art-caption"><span className="pulse-dot" /> A capability, not another password</div>
    </div>
  );
}

function StoryStep({ stage, index }: { stage: typeof stages[number]; index: number }) {
  return (
    <motion.article className={`story-step step-${stage.color}`} variants={rise} initial="hidden" whileInView="visible" viewport={{ once: true, amount: .25 }}>
      <div className="story-step-top"><span>{stage.number}</span><span className="story-step-label">{stage.label}</span></div>
      <div className="story-step-art">
        {index === 0 && <div className="inventory-art">{Array.from({ length: 7 }).map((_, i) => <motion.div key={i} className="mini-note" initial={{ opacity: 0, y: 16, rotate: -8 }} whileInView={{ opacity: 1, y: 0, rotate: (i - 3) * 4 }} transition={{ delay: i * .08, duration: .5 }}><NoteGlyph small /></motion.div>)}</div>}
        {index === 1 && <div className="wallet-art"><div className="wallet-glow" /><Wallet size={54} strokeWidth={1.1} /><motion.div className="wallet-note" animate={{ y: [0, -5, 0], rotate: [-3, 3, -3] }} transition={{ duration: 3.5, repeat: Infinity }}><NoteGlyph small /></motion.div></div>}
        {index === 2 && <div className="bind-art"><div className="bind-doc"><span>PAYMENT CHANGE</span><strong>Northstar Components</strong><small>New account ···· 4821</small><div className="bind-line" /></div><motion.div className="bind-lock" animate={{ scale: [1, 1.08, 1] }} transition={{ duration: 2.8, repeat: Infinity }}><LockKeyhole size={25} /></motion.div></div>}
        {index === 3 && <div className="spend-art"><div className="spend-ring"><motion.div className="spend-sweep" animate={{ rotate: 360 }} transition={{ duration: 9, repeat: Infinity, ease: "linear" }} /><Check size={35} /></div><span>VALID ONCE</span></div>}
      </div>
      <h3>{stage.title}</h3><p>{stage.copy}</p>
    </motion.article>
  );
}

export function StoryExperience() {
  const [attack, setAttack] = useState("replay");
  const [scenarioId, setScenarioId] = useState(scenarios[0].id);
  const [scenarioStep, setScenarioStep] = useState(4);
  const [artifactId, setArtifactId] = useState(proofArtifacts[0].id);
  const active = attacks.find((item) => item.id === attack) ?? attacks[0];
  const activeScenario = scenarios.find((s) => s.id === scenarioId) ?? scenarios[0];
  const activeArtifact = proofArtifacts.find((a) => a.id === artifactId) ?? proofArtifacts[0];
  const clampedStep = Math.min(scenarioStep, activeScenario.steps.length);
  const Icon = active.icon;

  return (
    <main className="story-site">
      <header className="story-header">
        <a href="#" className="story-brand"><span className="story-brand-mark"><NoteGlyph small /></span><span>TORN <i>NOTE</i></span><span className="v010-badge">v{artifacts.version}</span></a>
        <nav><a href="#protocol">Architecture</a><a href="#klein-bottle">Klein Defense</a><a href="#sandboxes">Sandboxes</a><a href="#use-cases">Use Cases</a><a href="#benchmarks">Benchmarks</a><a href="#simulations">Proofs</a><a href="identity-wallet/">Identity Wallet</a></nav>
        <a className="story-github" href="https://github.com/darshanredkar11/torn-note-cryptography/releases/tag/v0.2.0" target="_blank" rel="noreferrer">Release v0.2.0 <ArrowUpRight size={14}/></a>
      </header>

      <section className="story-hero">
        <div className="story-hero-grid" />
        <div className="story-container story-hero-inner">
          <motion.div className="story-hero-copy" initial="hidden" animate="visible" variants={rise}>
            <div className="story-eyebrow"><span className="pulse-dot" /> v{artifacts.version} · CURVE-FREE PQC &amp; IMPACT NULLIFICATION</div>
            <h1>Let the attacker attack.<br/><span>Stolen keys yield garbage.</span></h1>
            <p>Assume the attacker already scraped endpoint RAM, hijacked relays, or breached a delegate KMS. Torn Note v0.2.0 combines 3-of-3 single-use custody, curve-free Goldilocks Poseidon2 FRI-STARKs, HybridPq signatures, tripwire decoys, and velocity breakers.</p>
            <p className="story-hero-answer">Verified across {artifacts.lean.modules.length} zero-<code>sorry</code> Lean 4 modules ({artifacts.lean.lakeJobs} jobs), 5 Rust crates with persistent SHA-256 WALs, and zero elliptic curves in the spend relation.</p>
            <div className="doc-pills" style={{ marginTop: 22 }}>
              <a className="story-primary-link" style={{ marginTop: 0 }} href="#protocol">Explore Protocol &amp; Live Demos <ArrowDown size={16}/></a>
              <a className="doc-pill" href="identity-wallet/">Open Identity Wallet Lab <ArrowUpRight size={13}/></a>
            </div>
          </motion.div>
          <HeroAnimation />
        </div>
        <div className="story-scroll-hint">SCROLL TO UNFOLD THE ARCHITECTURE <span /></div>
      </section>

      <section className="auth-ribbon" aria-label="Cryptographic authenticity badges">
        <div className="story-container auth-ribbon-inner">
          <a className="auth-badge" href="https://github.com/darshanredkar11/torn-note-cryptography/tree/main/lean/TornNoteFormal" target="_blank" rel="noreferrer"><CheckCircle2 size={13}/> Lean 4: {artifacts.lean.modules.length} Modules · {artifacts.lean.lakeJobs} Jobs · 0 sorry</a>
          <a className="auth-badge" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/proofs/stark_proof.json" target="_blank" rel="noreferrer"><CheckCircle2 size={13}/> Goldilocks FRI-STARK ({artifacts.stark.verifyAvgMs} ms · 0 curves)</a>
          <a className="auth-badge" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/proofs/evidence_bundle.json" target="_blank" rel="noreferrer"><CheckCircle2 size={13}/> proofs/evidence_bundle.json ({artifacts.evidenceBundle.offlineVerifyReleaseMs} ms verify)</a>
          <a className="auth-badge" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/docs/core/ARCHITECTURE_AND_PHILOSOPHY.md" target="_blank" rel="noreferrer">Architecture</a>
          <a className="auth-badge" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/docs/releases/v0.2.0/ATTACK_NULLIFICATION_PLAYBOOK.md" target="_blank" rel="noreferrer">Attack Playbook</a>
          <a className="auth-badge" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/docs/core/MATHEMATICAL_OPERABILITY_REFERENCE.md" target="_blank" rel="noreferrer">Math Spec</a>
          <a className="auth-badge" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/docs/core/BUSINESS_USE_CASES_AND_DEPLOYMENT.md" target="_blank" rel="noreferrer">Use Cases</a>
        </div>
      </section>

      <section className="story-problem" id="problem">
        <div className="story-container problem-grid">
          <motion.div className="problem-copy" variants={rise} initial="hidden" whileInView="visible" viewport={{ once: true }}>
            <div className="story-eyebrow">THE EVERYDAY PROBLEM</div>
            <h2>A familiar request.<br/><span>A very expensive mistake.</span></h2>
            <p>Your finance team receives an email from a known supplier. Their bank details have changed. The employee is legitimate. The login is legitimate. But is the requested change legitimate?</p>
            <div className="problem-quote"><span>INCOMING REQUEST</span><strong>“We've changed our bank account. Please update the details before the next payment.”</strong><small>Northstar Components · Supplier email</small></div>
          </motion.div>
          <motion.div className="fraud-scene" initial={{ opacity: 0, x: 35 }} whileInView={{ opacity: 1, x: 0 }} viewport={{ once: true }} transition={{ duration: .8 }}>
            <div className="fraud-scene-head"><span>PAYMENT WORKFLOW</span><span className="fraud-risk"><i/> RISK SCENARIO</span></div>
            <div className="fraud-flow">
              <div className="fraud-actor"><div className="actor-avatar">FC</div><span>Finance team</span><small>Authenticated employee</small></div>
              <motion.div className="fraud-arrow" animate={{ scaleX: [0.65, 1, .65] }} transition={{ duration: 2.2, repeat: Infinity }} />
              <div className="fraud-bank"><div className="bank-icon">₹</div><span>Supplier payment</span><small>Destination changed</small></div>
            </div>
            <div className="fraud-alert"><ShieldX size={19}/><div><strong>Identity alone doesn't prove intent</strong><small>A valid session can still be used to approve the wrong details.</small></div></div>
            <div className="fraud-scene-foot"><span>THE GAP</span><strong>Who logged in ≠ What should be approved</strong></div>
          </motion.div>
        </div>
      </section>

      <section className="story-idea">
        <div className="story-container idea-inner">
          <motion.div className="idea-intro" variants={rise} initial="hidden" whileInView="visible" viewport={{ once: true }}>
            <div className="story-eyebrow">THE IDEA, WITHOUT THE JARGON</div>
            <h2>Think of a Torn Note as a <span>secure, single-use pass.</span></h2>
            <p>Imagine a business issues a limited batch of special passes. Each pass represents a bounded authorization. It can be checked against what the issuer created, tied to a particular action, and consumed when accepted.</p>
          </motion.div>
          <div className="idea-note-stage">
            <motion.div className="idea-note-card" initial={{ opacity: 0, y: 30, rotate: -8 }} whileInView={{ opacity: 1, y: 0, rotate: 3 }} viewport={{ once: true }} transition={{ type: "spring", stiffness: 80, damping: 15 }}>
              <NoteGlyph/>
              <div className="idea-note-copy"><span>TORN NOTE · CONCEPT</span><strong>ONE ACTION.<br/>ONE AUTHORIZATION.</strong><small>Issued by a trusted authority</small></div>
              <div className="idea-note-stamp">SINGLE<br/>USE</div>
            </motion.div>
            <div className="idea-note-orbit orbit-a"/><div className="idea-note-orbit orbit-b"/>
            <div className="idea-callout callout-one">Limited inventory</div><div className="idea-callout callout-two">Verifiable origin</div><div className="idea-callout callout-three">Consumed on use</div>
          </div>
        </div>
        <div className="story-container idea-footnote"><span>THE IMPORTANT DIFFERENCE</span><p>It's not simply a token with an expiry date. The research explores issuer-committed note inventory, independent proof factors, transaction binding and one-time consumption working together.</p></div>
      </section>

      <section className="story-how" id="how">
        <div className="story-container">
          <div className="story-section-heading">
            <div className="story-eyebrow">FOLLOW THE NOTE</div>
            <h2>From creation to <span>one-time approval.</span></h2>
            <p>Four moments. One simple story. Scroll through how the authorization is intended to work.</p>
          </div>
          <div className="story-steps">{stages.map((stage, index) => <StoryStep key={stage.number} stage={stage} index={index}/>)}</div>
        </div>
      </section>

      <section className="story-protection" id="protection">
        <div className="story-container">
          <div className="story-section-heading">
            <div className="story-eyebrow">LET'S TRY TO BREAK IT</div>
            <h2>What if someone <span>tries something sneaky?</span></h2>
            <p>Choose an attack. See which check is designed to stop it.</p>
          </div>
          <div className="attack-lab">
            <div className="attack-options">
              {attacks.map((item) => <button key={item.id} onClick={() => setAttack(item.id)} className={attack === item.id ? "attack-option selected" : "attack-option"}><span>{item.id === "replay" ? "01" : item.id === "change" ? "02" : item.id === "forge" ? "03" : "04"}</span>{item.title}<ArrowRight size={15}/></button>)}
            </div>
            <div className="attack-result" aria-live="polite">
              <AnimatePresence mode="wait">
                <motion.div key={active.id} className="attack-result-inner" initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -10 }} transition={{ duration: .25 }}>
                  <div className="attack-visual"><div className="attack-icon"><Icon size={31}/></div><motion.div className="attack-cross" initial={{ scale: .4, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={{ delay: .18 }}><X size={22}/></motion.div></div>
                  <div className="attack-attempt-label">THE ATTEMPT</div><h3>{active.attempt}</h3>
                  <div className="attack-blocked"><CheckCircle2 size={18}/><strong>{active.result}</strong></div>
                  <p>{active.detail}</p>
                </motion.div>
              </AnimatePresence>
              <div className="attack-foot">Illustrative security behavior · not a live attack or production verifier</div>
            </div>
          </div>
          <p className="protection-caveat">These controls reduce specific authorization risks; they do not eliminate phishing, compromised endpoints, collusion, insider threats or implementation flaws. Security still depends on the complete system.</p>
        </div>
      </section>

      <section className="story-identity">
        <div className="story-container identity-grid">
          <div>
            <div className="story-eyebrow">AND WHAT ABOUT PASSKEYS?</div>
            <h2>Keep the passkey.<br/><span>Give the action its own proof.</span></h2>
            <p>Passkeys and Torn Note solve related but different problems. A passkey helps establish that the right person is present. Torn Note adds a separate authorization proof for the specific business action.</p>
          </div>
          <div className="identity-compare">
            <div className="identity-item"><div className="identity-symbol"><Fingerprint size={30}/></div><div><span>PASSKEY · IDENTITY</span><strong>Is this really you?</strong><small>Validates an authenticator assertion and a fresh challenge.</small></div></div>
            <div className="identity-plus">+</div>
            <div className="identity-item note-identity"><div className="identity-symbol"><NoteGlyph small/></div><div><span>TORN NOTE · AUTHORIZATION</span><strong>May this exact action proceed?</strong><small>Checks an issued capability, its proof and its transaction binding.</small></div></div>
            <div className="identity-outcome"><CheckCircle2 size={19}/> Independent evidence for one consequential decision</div>
          </div>
        </div>
        <div className="story-container identity-note">Integration note: WebAuthn credentials and Torn Note Ed25519 factors are separate proof systems. A future integration must explicitly bind the same transaction digest into the server-generated passkey challenge and the Torn Note authorization.</div>
      </section>

      <section className="story-benefits">
        <div className="story-container">
          <div className="story-section-heading"><div className="story-eyebrow">WHY THIS COULD MATTER</div><h2>Make high-impact actions <span>harder to misuse.</span></h2></div>
          <div className="benefit-grid">
            <article><span>01</span><h3>Less reusable authority</h3><p>A note is designed for a bounded authorization, not an all-purpose credential that can be reused indefinitely.</p></article>
            <article><span>02</span><h3>Clearer intent</h3><p>Bind approval to the exact operation so a valid proof cannot simply be moved to a different transaction.</p></article>
            <article><span>03</span><h3>Verifiable issuance</h3><p>Check that a note belongs to an issuer-committed inventory rather than trusting a note-shaped object presented by a caller.</p></article>
            <article><span>04</span><h3>Replay resistance</h3><p>Track consumption so the same authorization cannot be accepted twice when the spend operation is atomic and durable.</p></article>
          </div>
        </div>
      </section>

      <section className="story-protocol-suite">
        <div className="story-container">
          <div className="story-section-heading">
            <div className="story-eyebrow">SECTION B · INTERACTIVE ARCHITECTURE &amp; LIVE CRYPTOGRAPHIC SANDBOXES</div>
            <h2>Step through the protocol. <span>Break it yourself.</span></h2>
            <p>Inspect all three cryptographic planes with Play/Pause SVG protocol animations, then test partial-host compromise, Byzantine witness forks (<code>2k &gt; n + f</code>), 8-shard nullifier races, and decoded W3C VCDM 2.0 COSE envelopes.</p>
          </div>

          <ProtocolDiagram />
          <InteractiveSandboxes />
        </div>
      </section>

      <UseCasesAndBenchmarks />

      <section className="story-simulations" id="simulations">
        <div className="story-container">
          <div className="story-section-heading">
            <div className="story-eyebrow">LIVE BENCHMARKS &amp; VERIFIED ARTIFACTS</div>
            <h2>Interactive simulations &amp; <span>real proof artifacts.</span></h2>
            <p>Walk through real-world attack, PQC STARK, tripwire, and concurrency scenarios backed by Rust <code>--release</code> tests, inspect real signed STARK/COSE/Lean 4 proof outputs in <code>proofs/</code>, and reproduce every millisecond locally.</p>
          </div>

          <div className="sim-tabs" role="tablist" aria-label="Real-world scenario selector">
            {scenarios.map((sc) => (
              <button
                key={sc.id}
                type="button"
                role="tab"
                aria-selected={scenarioId === sc.id}
                onClick={() => {
                  setScenarioId(sc.id);
                  setScenarioStep(sc.steps.length);
                }}
                className={scenarioId === sc.id ? "sim-tab active" : "sim-tab"}
              >
                <span>{sc.short.split(" · ")[0]}</span>
                {sc.short.split(" · ")[1]}
              </button>
            ))}
          </div>

          <div className="sim-workspace">
            <div className="sim-trace-panel">
              <div className="sim-trace-head">
                <div>
                  <div className="story-eyebrow">RUST &amp; NODE REAL-WORLD SCENARIO</div>
                  <h3>{activeScenario.title}</h3>
                  <p>{activeScenario.summary}</p>
                </div>
                <span className="sim-metric-pill">{activeScenario.metric}</span>
              </div>

              <div className="sim-controls">
                <button
                  type="button"
                  className="sim-btn"
                  onClick={() =>
                    setScenarioStep((prev) =>
                      prev >= activeScenario.steps.length ? 1 : prev + 1
                    )
                  }
                >
                  {clampedStep >= activeScenario.steps.length ? "Replay Step 1" : `Step ${clampedStep + 1} / ${activeScenario.steps.length}`}
                  <ArrowRight size={13} />
                </button>
                <button
                  type="button"
                  className="sim-btn secondary"
                  onClick={() => setScenarioStep(activeScenario.steps.length)}
                >
                  Reveal All Steps
                </button>
              </div>

              <div className="sim-steps">
                {activeScenario.steps.map((st, idx) => {
                  const reached = idx < clampedStep;
                  const current = idx + 1 === clampedStep;
                  return (
                    <div
                      key={st.label}
                      className={`sim-step-item ${reached ? "reached" : ""} ${current ? "current" : ""}`}
                    >
                      <div className="sim-step-num">{st.label}</div>
                      <div className="sim-step-body">
                        <strong>{st.title}</strong>
                        <small>{st.detail}</small>
                      </div>
                      <span className={`sim-step-outcome ${st.status}`}>{st.outcome}</span>
                    </div>
                  );
                })}
              </div>

              <div className="sim-cmd-bar">$ {activeScenario.cmd}</div>
            </div>

            <div className="proof-inspector-panel" id="proofs">
              <div className="story-eyebrow">VERIFIED PROOF ARTIFACTS (proofs/)</div>
              <div className="proof-tab-row">
                {proofArtifacts.map((art) => (
                  <button
                    key={art.id}
                    type="button"
                    onClick={() => setArtifactId(art.id)}
                    className={artifactId === art.id ? "proof-tab-btn active" : "proof-tab-btn"}
                  >
                    {art.tab}
                  </button>
                ))}
              </div>
              <div className="proof-status-line">
                <span><CheckCircle2 size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 5 }} />{activeArtifact.status}</span>
              </div>
              <pre className="proof-code-box">{activeArtifact.excerpt}</pre>
              <div className="sim-cmd-bar">$ {activeArtifact.cmd}</div>
              <div className="doc-pills" style={{ marginTop: 4 }}>
                <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/docs/releases/v0.2.0/SIMULATION_AND_BENCHMARK_REPORT.md" target="_blank" rel="noreferrer">v0.2.0 Benchmark Report <ArrowUpRight size={13}/></a>
                <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/tree/main/proofs" target="_blank" rel="noreferrer">Browse proofs/ <ArrowUpRight size={13}/></a>
              </div>
            </div>
          </div>
        </div>
      </section>

      <KleinBottleSection />

      <section className="story-research" id="research">
        <div className="story-container research-grid">
          <div>
            <div className="story-eyebrow">v0.3.5 FORMAL VERIFICATION &amp; DOCS</div>
            <h2>Machine-checked math. Zero elliptic curves in PQC mode.</h2>
            <p>All ten Lean 4 formal modules compile with zero <code>sorry</code> placeholders and zero custom axioms—adding Klein Bottle non-orientable state transitions, Goldilocks curve-free key derivation, tripwire batch kill switches, and sliding-window velocity caps alongside core <code>v1_golden.json</code> parity.</p>
            <div className="lean-meta-strip">
              <span>Merkle.lean</span>
              <span>Authorization.lean</span>
              <span>SpendStateMachine.lean</span>
              <span>ZKRelation.lean</span>
              <span>ShamirGF256.lean</span>
              <span>TrustLog.lean</span>
              <span>CurveFreeZKRelation.lean</span>
              <span>TripwireRevocation.lean</span>
              <span>VelocityPolicy.lean</span>
              <span>KleinBottle.lean</span>
            </div>
            <div className="doc-pills">
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/docs/core/ARCHITECTURE_AND_PHILOSOPHY.md" target="_blank" rel="noreferrer">Core Architecture <ArrowUpRight size={13}/></a>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/docs/releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md" target="_blank" rel="noreferrer">v0.2.0 PQC Spec <ArrowUpRight size={13}/></a>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/docs/releases/v0.2.0/ATTACK_NULLIFICATION_PLAYBOOK.md" target="_blank" rel="noreferrer">Attack Playbook <ArrowUpRight size={13}/></a>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/docs/core/MATHEMATICAL_OPERABILITY_REFERENCE.md" target="_blank" rel="noreferrer">Math Reference <ArrowUpRight size={13}/></a>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/docs/core/BUSINESS_USE_CASES_AND_DEPLOYMENT.md" target="_blank" rel="noreferrer">Use Cases <ArrowUpRight size={13}/></a>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/CHANGELOG.md" target="_blank" rel="noreferrer">v0.2.0 Changelog <ArrowUpRight size={13}/></a>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/rust/README.md" target="_blank" rel="noreferrer">Rust Workspace <ArrowUpRight size={13}/></a>
            </div>
          </div>
          <div className="research-facts">
            <div><span>01</span><strong>Lean 4 Proof Suite (10 Modules, Zero <code>sorry</code>)</strong><small>Covers Merkle soundness, strict subset &amp; fabrication impossibility, single-spend shards, GF(256) Shamir secrecy, <code>2k &gt; n + f</code> quorums, curve-free Goldilocks PQ key derivation, tripwire batch kill switches, velocity limits, and Klein Bottle σ ∈ &#123;+1,-1&#125; non-orientable state absorption.</small></div>
            <div><span>02</span><strong>Curve-Free Goldilocks STARK &amp; HybridPq</strong><small>Eliminates BN254/BabyJubjub via 64-bit Goldilocks Poseidon2 FRI-STARKs (<code>1.783 ms</code> prove / <code>0.522 ms</code> verify) and dual Ed25519 + SLH-DSA-SHA2-FORS signatures.</small></div>
            <div><span>03</span><strong>Rust 5-Crate Chain-of-Trust &amp; Nullification Workspace</strong><small><code>trust-log</code>, <code>nullifier-registry</code> (SHA-256 <code>ShardWal</code> + tripwires), <code>zk-stark</code>, <code>oblivious-relay</code> (<code>BlindRelay</code>), and <code>vc-envelope</code> (W3C VCDM 2.0 / OpenID4VP).</small></div>
            <div><span>04</span><strong>Java, Node.js &amp; Frozen v0.1.0 Differential Baseline</strong><small>Java Spring Boot + <code>YubicoWebAuthnAssertionEngine</code> + MongoDB identity wallet, Node.js WebCrypto/Shamir lab, plus frozen <code>v0.1.0</code> Circom reference under <code>docs/releases/v0.1.0/</code>.</small></div>
          </div>
        </div>
      </section>

      <section className="story-status">
        <div className="story-container">
          <div className="story-eyebrow">HONEST ABOUT v0.2.0</div>
          <h2>Verified protocol &amp; reference stack, <span>not a turnkey SaaS product.</span></h2>
          <div className="status-columns">
            <div><div className="status-column-label done"><Check size={15}/> VERIFIED &amp; IMPLEMENTED IN v0.3.5</div><ul><li>10 zero-<code>sorry</code> Lean 4 formal modules verified across 24 Lake jobs (including Gate K5 <code>KleinBottle.lean</code>)</li><li>Curve-free <code>Plonky3 0.8.0</code> Ratchet + <code>O(1)</code> Folded IVC (<code>torn-note-zk-stark</code>) &amp; <code>SignatureSuite::HybridPq</code></li><li>Klein Bottle <code>v0.3.5</code> non-orientable state machine, active-breach tripwire decoys, velocity breakers, oblivious <code>BlindRelay</code>, and persistent <code>ShardWal</code></li><li>Cross-runtime <code>v1_golden.json</code> parity + Java WebAuthn wallet, Node.js lab, and Next.js showcase</li></ul></div>
            <div><div className="status-column-label planned">NEXT ENGINEERING WORK</div><ul><li>Multi-organization WAN witness &amp; sharded nullifier Raft cluster operations</li><li>NIST ML-DSA-65 hardware HSM/KMS integration alongside SLH-DSA-SHA2-FORS</li><li>External third-party cryptographic audit of Rust PQC crates and Lean axioms</li><li>Hyperswitch multi-region payout latency &amp; chaos benchmark lab</li></ul></div>
          </div>
          <p className="status-disclaimer">The animated scenes and attack lab on this page are educational browser simulations; the Identity Wallet page executes local browser Web Crypto (AES-256-GCM &amp; GF(256) Shamir) on synthetic data only. For runnable tests and full specifications, inspect the verified Lean 4, Rust, Java, Node.js, and historical Circom suites in the v0.2.0 repository.</p>
        </div>
      </section>

      <footer className="story-footer"><div className="story-container footer-story-inner"><a href="#" className="story-brand"><span className="story-brand-mark"><NoteGlyph small/></span><span>TORN <i>NOTE</i></span></a><p>Torn Note Cryptography v0.2.0 · Assume compromise; collapse stolen secrets into zero utility.</p><a href="https://github.com/darshanredkar11/torn-note-cryptography/releases/tag/v0.2.0" target="_blank" rel="noreferrer">Open v0.2.0 release <ArrowUpRight size={14}/></a></div></footer>
    </main>
  );
}
