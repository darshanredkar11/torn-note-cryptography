"use client";

import { useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  ArrowDown, ArrowRight, ArrowUpRight, Check, CheckCircle2, Fingerprint,
  LockKeyhole, RefreshCw, ShieldCheck, ShieldX, Wallet, X,
} from "lucide-react";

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
  const active = attacks.find((item) => item.id === attack) ?? attacks[0];
  const Icon = active.icon;

  return (
    <main className="story-site">
      <header className="story-header">
        <a href="#" className="story-brand"><span className="story-brand-mark"><NoteGlyph small /></span><span>TORN <i>NOTE</i></span><span className="v010-badge">v0.1.0</span></a>
        <nav><a href="#how">How it works</a><a href="identity-wallet/">Identity Wallet</a><a href="#trust-chain">Chain of Trust</a><a href="#protection">What it protects</a><a href="#research">Research</a></nav>
        <a className="story-github" href="https://github.com/darshanredkar11/torn-note-cryptography/releases/tag/v0.1.0" target="_blank" rel="noreferrer">Release v0.1.0 <ArrowUpRight size={14}/></a>
      </header>

      <section className="story-hero">
        <div className="story-hero-grid" />
        <div className="story-container story-hero-inner">
          <motion.div className="story-hero-copy" initial="hidden" animate="visible" variants={rise}>
            <div className="story-eyebrow"><span className="pulse-dot" /> v0.1.0 RELEASE · FORMALLY VERIFIED IN LEAN 4 · 5-RUNTIME LOCKSTEP</div>
            <h1>Not just <em>who</em> you are.<br/>But <span>what you're allowed to do.</span></h1>
            <p>Logging in proves your identity. But should a login alone be enough to change a supplier's bank account, authorize an AI agent payout, or grant administrator access?</p>
            <p className="story-hero-answer">Torn Note v0.1.0 delivers single-use, split-custody transaction authorization—verified across 6 Lean 4 proof modules, RFC 9942/9943 witnessed transparency logs, W3C VCDM 2.0 COSE envelopes, and Groth16 zero-knowledge proofs pinned to <code>vectors/v1_golden.json</code>.</p>
            <a className="story-primary-link" href="#problem">See why it matters <ArrowDown size={16}/></a>
          </motion.div>
          <HeroAnimation />
        </div>
        <div className="story-scroll-hint">SCROLL TO UNFOLD THE IDEA <span /></div>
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

      <section className="story-trust-chain" id="trust-chain">
        <div className="story-container">
          <div className="story-section-heading">
            <div className="story-eyebrow">PHASE 2 · WITNESSED CHAIN OF TRUST</div>
            <h2>Blockchain-grade anti-equivocation <span>without a blockchain.</span></h2>
            <p>v0.1.0 pairs offline-verifiable split-custody notes with a 3-crate Rust transparency and nullifier stack anchored by C2SP <code>tlog-tiles</code>, RFC 9942 COSE receipts, and strict Byzantine witness quorums (<code>2k &gt; n + f</code>).</p>
          </div>
          <div className="benefit-grid">
            <article><span>01 · TRUST LOG</span><h3>RFC 9942 / 9943 C2SP Tiles</h3><p>Append-only Merkle log emitting COSE_Sign1 inclusion receipts and co-signed checkpoints across a 2k &gt; n + f witness quorum—zero consensus tax or gas fees.</p></article>
            <article><span>02 · DELEGATION &amp; QUOTAS</span><h3>Bound Batch Manifests</h3><p>Root-anchored <code>DelegationVc</code> bounds each issuer by <code>max_note_count</code>, <code>max_batches</code>, scope, and revocation epoch before any note is minted.</p></article>
            <article><span>03 · W3C VCDM 2.0</span><h3>Compact COSE Envelopes</h3><p>Interoperable <code>application/vc+cose</code> and OpenID4VP <code>application/vp+cose</code> presentations carry dual Ed25519 proofs, Merkle path, and transparency receipts.</p></article>
            <article><span>04 · SHARDED MESH</span><h3>Atomic Nullifier Consumption</h3><p>Deterministic <code>u32</code> shard routing persists <code>eta</code> atomically: unseen spends issue a signed <code>SpendReceipt</code>, retries are idempotent, conflicts return <code>409</code>.</p></article>
          </div>
          <div className="usecase-band">
            <div className="usecase-band-head">
              <h3>High-Stakes Applications Without Consensus Overhead</h3>
              <span>ZERO-UTILITY COMPROMISE IN PRACTICE</span>
            </div>
            <div className="benefit-grid">
              <article><span>USE CASE A</span><h3>AI Agentic Treasury Guardrails</h3><p>Pre-issue bounded single-use leaves inside an autonomous payout agent's hot memory; stealing the agent yields zero spend capability without co-custody.</p></article>
              <article><span>USE CASE B</span><h3>Vendor &amp; Bank-Rail Controls</h3><p>Pair WebAuthn WYSIWYS approval with a Torn Note spend to stop supplier-account takeover, inbox compromise, and replay fraud.</p></article>
              <article><span>USE CASE C</span><h3>Interbank &amp; Offline Settlement</h3><p>Verify offline Merkle and COSE receipts at edge endpoints while synchronizing deterministic nullifier shards on commit.</p></article>
              <article><span>USE CASE D</span><h3>Privacy-Preserving ZK Spends</h3><p>Prove Merkle membership and leaf ownership via Circom Groth16 without revealing which issued leaf authorized the transaction.</p></article>
            </div>
          </div>
        </div>
      </section>

      <section className="story-research" id="research">
        <div className="story-container research-grid">
          <div>
            <div className="story-eyebrow">v0.1.0 FORMAL VERIFICATION &amp; DOCS</div>
            <h2>Machine-checked math. Five runtimes in strict lockstep.</h2>
            <p>All six Lean 4 formal modules compile with zero <code>sorry</code> placeholders—catching five real protocol flaws (including the <code>2k &gt; n + f</code> witness quorum bound and delegation quota loopholes)—and pin Lean 4, Rust, Java, Node.js, and Circom 2.2.x to <code>vectors/v1_golden.json</code>.</p>
            <div className="lean-meta-strip">
              <span>Merkle.lean</span>
              <span>Authorization.lean</span>
              <span>SpendStateMachine.lean</span>
              <span>ZKRelation.lean</span>
              <span>ShamirGF256.lean</span>
              <span>TrustLog.lean</span>
            </div>
            <div className="doc-pills">
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/v0.1.0/docs/RESEARCH_WHITEPAPER.md" target="_blank" rel="noreferrer">Research Whitepaper <ArrowUpRight size={13}/></a>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/v0.1.0/docs/MATHEMATICAL_OPERABILITY_REFERENCE.md" target="_blank" rel="noreferrer">12-Chapter Math Spec <ArrowUpRight size={13}/></a>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/v0.1.0/docs/BUSINESS_ARCHITECTURE_AND_USE_CASES.md" target="_blank" rel="noreferrer">Business Architecture <ArrowUpRight size={13}/></a>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/v0.1.0/CHANGELOG.md" target="_blank" rel="noreferrer">v0.1.0 Changelog <ArrowUpRight size={13}/></a>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/v0.1.0/rust/README.md" target="_blank" rel="noreferrer">Rust Workspace <ArrowUpRight size={13}/></a>
            </div>
          </div>
          <div className="research-facts">
            <div><span>01</span><strong>Lean 4 Proof Suite (6 Modules, Zero <code>sorry</code>)</strong><small>Proves Merkle depth/uniqueness, strict dual-key + epoch non-interference, shard atomic at-most-once spend, ZK domain binding, GF(256) Shamir secret secrecy, and <code>2k &gt; n + f</code> split-view exclusion.</small></div>
            <div><span>02</span><strong>Track 1 Cross-Runtime Lockstep</strong><small>Fixed <code>EMPTY_LEAF</code> padding, domain prefixes <code>0x00..0x02</code>, zero-scalar ZK guards, and <code>batch_id</code> binding shared identically across Lean 4, Rust, Java, Node.js, and Circom.</small></div>
            <div><span>03</span><strong>Rust Phase 2 Workspace (3 Crates)</strong><small><code>torn-note-trust-log</code>, <code>torn-note-nullifier-registry</code>, and <code>torn-note-vc-envelope</code> implementing RFC 9942/9943 COSE receipts, sharded nullifiers, and W3C VCDM 2.0 envelopes with revocation enforcement.</small></div>
            <div><span>04</span><strong>Java, Node.js &amp; Circom 2.2.x Toolchains</strong><small>Java Spring Boot + <code>YubicoWebAuthnAssertionEngine</code> + MongoDB identity wallet, Node.js WebCrypto/Shamir reference &amp; benchmarks, and Groth16 Circom R1CS verified with <code>--sanity_check 2</code>.</small></div>
          </div>
        </div>
      </section>

      <section className="story-status">
        <div className="story-container">
          <div className="story-eyebrow">HONEST ABOUT v0.1.0</div>
          <h2>Verified protocol &amp; reference stack, <span>not a turnkey SaaS product.</span></h2>
          <div className="status-columns">
            <div><div className="status-column-label done"><Check size={15}/> VERIFIED &amp; IMPLEMENTED IN v0.1.0</div><ul><li>6 zero-<code>sorry</code> Lean 4 formal modules with 5 machine-checked counterexamples</li><li>Cross-runtime <code>v1_golden.json</code> parity across Lean 4, Rust, Java, Node.js, and Circom 2.2.x</li><li>Rust 3-crate Witnessed Chain of Trust (C2SP <code>tlog-tiles</code>, RFC 9942/9943, VCDM 2.0 COSE, sharded nullifiers)</li><li>Java Spring Boot identity wallet (<code>YubicoWebAuthnAssertionEngine</code>), Node.js Shamir lab, and Next.js showcase</li></ul></div>
            <div><div className="status-column-label planned">NEXT ENGINEERING WORK</div><ul><li>Multi-organization WAN witness &amp; sharded nullifier Raft cluster operations</li><li>Hardware-backed HSM/KMS root-anchor and guardian key custody</li><li>External cryptographic audit of Rust crates, Circom trusted setup, and Lean axioms</li><li>Hyperswitch 4-model planned payout latency &amp; chaos benchmark lab</li></ul></div>
          </div>
          <p className="status-disclaimer">The animated scenes and attack lab on this page are educational browser simulations; the Identity Wallet page executes local browser Web Crypto (AES-256-GCM &amp; GF(256) Shamir) on synthetic data only. For runnable tests and full specifications, inspect the verified Lean 4, Rust, Java, Node.js, and Circom suites in the v0.1.0 repository.</p>
        </div>
      </section>

      <footer className="story-footer"><div className="story-container footer-story-inner"><a href="#" className="story-brand"><span className="story-brand-mark"><NoteGlyph small/></span><span>TORN <i>NOTE</i></span></a><p>Torn Note Cryptography v0.1.0 · Authorization should be as specific as the action it protects.</p><a href="https://github.com/darshanredkar11/torn-note-cryptography/releases/tag/v0.1.0" target="_blank" rel="noreferrer">Open v0.1.0 release <ArrowUpRight size={14}/></a></div></footer>
    </main>
  );
}
