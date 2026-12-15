"use client";

import { useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { ArrowDown, ArrowRight, ArrowUpRight, Check, Fingerprint, LockKeyhole, RefreshCw, ShieldAlert, ShieldCheck, ShieldX, Wallet, X } from "lucide-react";
import artifacts from "@/lib/artifacts.json";
import { ProtocolDiagram } from "@/components/protocol-diagram";
import { InteractiveSandboxes } from "@/components/interactive-sandboxes";
import { DeployAndSdksSection } from "@/components/deploy-and-sdks-section";
import { UseCasesAndBenchmarks } from "@/components/usecases-and-benchmarks";

const scenes = [
  { kicker: "01 / THE OLD ASSUMPTION", title: "A credential proves who you are. But how much authority should it carry?", body: "Passwords, sessions and keys are useful—and often reusable. If an endpoint or token is compromised, an attacker may inherit more future authority than the original action required.", label: "Reusable authority", state: "credential" },
  { kicker: "02 / A DIFFERENT PRIMITIVE", title: "What if authority came in a finite inventory?", body: "Torn Note explores issuer-committed, bounded authorization notes: a capability with a defined origin and proof path, not an indefinitely reusable secret.", label: "Finite authorization", state: "inventory" },
  { kicker: "03 / BIND INTENT", title: "Make the approval about this action—not any action.", body: "Canonical transaction data is digested and bound to the authorization. Change the destination, amount or operation, and the proof should no longer match the request.", label: "Action-bound proof", state: "binding" },
  { kicker: "04 / VERIFY & CONSUME", title: "Check the evidence. Commit once. Reject replay.", body: "The verifier checks provenance, required proofs and transaction binding; durable atomic spend-state prevents the same note from being accepted twice.", label: "Single accepted spend", state: "spent" },
  { kicker: "05 / DESIGN FOR COMPROMISE", title: "Assume secrets can leak. Reduce what a leak can buy.", body: "The research combines constrained authorization with witnessed logs, split custody, nullifier state and adversarial defenses. No single mechanism makes a system invulnerable; the aim is to limit misuse and make checks inspectable.", label: "Bounded blast radius", state: "defense" },
];

const attackCases = [
  { id: "replay", title: "Replay a captured approval", attempt: "Submit the same authorization a second time.", verdict: "Already consumed", detail: "A durable nullifier / spend-state check is intended to enforce one accepted spend per note.", icon: RefreshCw },
  { id: "tamper", title: "Swap the destination", attempt: "Keep the approval, change the bank account or amount.", verdict: "Digest mismatch", detail: "The authorization is bound to canonical transaction intent; changed fields must produce a different digest.", icon: Wallet },
  { id: "forge", title: "Invent a note", attempt: "Present a note that was never part of issuer-committed inventory.", verdict: "Issuer proof missing", detail: "Verifier-side provenance and inclusion checks are designed to reject fabricated inventory.", icon: ShieldX },
  { id: "delegate", title: "Exceed delegated limits", attempt: "Mint past a delegation quota or equivocate in a witnessed log.", verdict: "Policy / quorum failure", detail: "Quota invariants and witnessed checkpoint consistency are separate checks; operational trust still depends on deployment and witness independence.", icon: ShieldAlert },
];

const links = [
  ["Protocol & wire contract", "products/passwordless-sidecar/docs/WIRE_CONTRACT_V1.md"],
  ["Architecture & philosophy", "pillars/01-core/docs/core/ARCHITECTURE_AND_PHILOSOPHY.md"],
  ["Benchmarks and methodology", "pillars/01-core/docs/BENCHMARKS.md"],
  ["Developer integration guide", "products/passwordless-sidecar/docs/guides/DEVELOPERS.md"],
  ["Deployment guide", "products/passwordless-sidecar/docs/guides/DEVOPS.md"],
  ["Research use cases", "pillars/01-core/docs/core/BUSINESS_USE_CASES_AND_DEPLOYMENT.md"],
];

function NoteMark() {
  return <svg viewBox="0 0 42 52" aria-hidden="true"><path d="M5 3h32v12l-4 5 4 5v24H5V37l4-5-4-5V3Z" fill="currentColor" fillOpacity=".12" stroke="currentColor"/><path d="m14 20 7 7-7 7m14-14-7 7 7 7" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round"/></svg>;
}

function SceneGraphic({ state }: { state: string }) {
  const labels = state === "credential" ? ["Credential", "Session", "API"] : state === "inventory" ? ["Issuer", "Finite notes", "Wallet"] : state === "binding" ? ["Intent", "Digest", "Proof"] : state === "spent" ? ["Verify", "Atomic commit", "Consumed"] : ["Compromise", "Constrain", "Contain"];
  return <div className="tn-scene-graphic" aria-label={labels.join(" to ")}>
    <div className="tn-graphic-orbit orbit-a"/><div className="tn-graphic-orbit orbit-b"/>
    <motion.div className="tn-graphic-core" key={state} initial={{ scale: .72, rotate: -8, opacity: 0 }} animate={{ scale: 1, rotate: 0, opacity: 1 }} transition={{ type: "spring", stiffness: 110, damping: 16 }}><NoteMark/><span>TORN NOTE</span><small>{state === "spent" ? "SPENT · NO REPLAY" : "AUTHORIZATION"}</small></motion.div>
    {labels.map((label,i)=><motion.div key={state+label} className={"tn-graphic-node node-"+i} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: i*.1 }}><b>{String(i+1).padStart(2,"0")}</b>{label}</motion.div>)}
    <div className="tn-graphic-signal"/>
  </div>;
}

export function StoryExperience() {
  const [sceneIndex, setSceneIndex] = useState(0);
  const [attackId, setAttackId] = useState("replay");
  const scene = scenes[sceneIndex];
  const attack = attackCases.find(a => a.id === attackId) ?? attackCases[0];
  const AttackIcon = attack.icon;
  const base = "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/";
  return <main className="tn-story">
    <header className="tn-nav">
      <a className="tn-brand" href="#top"><span className="tn-brand-mark"><NoteMark/></span><span>TORN <i>NOTE</i></span><small>CRYPTOGRAPHY</small></a>
      <nav><a href="#idea">The idea</a><a href="#mechanism">How it works</a><a href="#adversary">Threat model</a><a href="#evidence">Evidence</a></nav>
      <a className="tn-nav-cta" href="https://github.com/darshanredkar11/torn-note-cryptography" target="_blank" rel="noreferrer">Explore source <ArrowUpRight size={15}/></a>
    </header>

    <section className="tn-hero" id="top">
      <div className="tn-hero-grid"/>
      <div className="tn-container tn-hero-inner">
        <motion.div className="tn-hero-copy" initial={{ opacity: 0, y: 22 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: .75 }}>
          <div className="tn-eyebrow"><span/> A RESEARCH PROTOTYPE FOR ACTION-BOUND AUTHORIZATION</div>
          <h1>What if stolen authority<br/><em>had nowhere useful to go?</em></h1>
          <p>Torn Note is exploring a different security primitive: finite, verifiable authorization that is bound to a specific intent and consumed when accepted.</p>
          <div className="tn-hero-actions"><a className="tn-button primary" href="#idea">Follow the story <ArrowDown size={16}/></a><a className="tn-button quiet" href="https://github.com/darshanredkar11/torn-note-cryptography/tree/main/docs" target="_blank" rel="noreferrer">Read the research <ArrowUpRight size={15}/></a></div>
          <div className="tn-hero-note"><LockKeyhole size={15}/> Assume compromise. Constrain what compromise can authorize.</div>
        </motion.div>
        <motion.div className="tn-hero-visual" initial={{ opacity: 0, scale: .94 }} animate={{ opacity: 1, scale: 1 }} transition={{ delay: .15, duration: .8 }}>
          <div className="tn-visual-top"><span>AUTHORIZATION MODEL / CONCEPT</span><span className="tn-live-dot">● EXPLORABLE</span></div>
          <SceneGraphic state="binding"/>
          <div className="tn-visual-foot"><span>ISSUED</span><i/><span>BOUND</span><i/><span>VERIFIED</span><i/><span>CONSUMED</span></div>
        </motion.div>
      </div>
      <div className="tn-hero-bottom"><span>FINITE AUTHORITY</span><span>CRYPTOGRAPHIC PROVENANCE</span><span>TRANSACTION BINDING</span><span>REPLAY RESISTANCE</span></div>
    </section>

    <section className="tn-story-section" id="idea">
      <div className="tn-container">
        <div className="tn-section-intro"><div className="tn-eyebrow">THE STORY IN FIVE SCENES · MOTIONSLIDES-INSPIRED</div><h2>From reusable credential<br/><em>to bounded permission.</em></h2><p>Move through the idea as a sequence—not a wall of cryptographic terminology.</p></div>
        <div className="tn-scene-player">
          <div className="tn-scene-rail">{scenes.map((s,i)=><button key={s.kicker} onClick={()=>setSceneIndex(i)} className={i===sceneIndex?"active":""}><span>{String(i+1).padStart(2,"0")}</span><b>{s.label}</b></button>)}</div>
          <div className="tn-scene-stage">
            <AnimatePresence mode="wait"><motion.div className="tn-scene-copy" key={sceneIndex} initial={{ opacity: 0, x: 22 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0, x: -16 }} transition={{ duration: .32 }}><div className="tn-eyebrow">{scene.kicker}</div><h3>{scene.title}</h3><p>{scene.body}</p><div className="tn-scene-controls"><button disabled={sceneIndex===0} onClick={()=>setSceneIndex(i=>i-1)}>Previous</button><span>{sceneIndex+1} / {scenes.length}</span><button onClick={()=>setSceneIndex(i=>(i+1)%scenes.length)}>{sceneIndex===scenes.length-1?"Replay story":"Next scene"} <ArrowRight size={14}/></button></div></motion.div></AnimatePresence>
            <AnimatePresence mode="wait"><motion.div className="tn-scene-art" key={scene.state} initial={{ opacity: 0, scale: .95 }} animate={{ opacity: 1, scale: 1 }} exit={{ opacity: 0, scale: .96 }} transition={{ duration: .35 }}><SceneGraphic state={scene.state}/></motion.div></AnimatePresence>
          </div>
        </div>
      </div>
    </section>

    <section className="tn-mechanism" id="mechanism"><div className="tn-container">
      <div className="tn-section-intro"><div className="tn-eyebrow">THE PROTOCOL SHAPE</div><h2>Five checks. <em>One consequential decision.</em></h2><p>Conceptual sequence; the concrete wire contract and implementation details live in the specifications.</p></div>
      <div className="tn-mechanism-grid">{[{n:"01",t:"Issue",d:"An authority commits to a bounded inventory and delegation policy."},{n:"02",t:"Hold",d:"A wallet or service receives a capability and its proof material."},{n:"03",t:"Bind",d:"The request is canonicalized; approval is tied to its transaction digest."},{n:"04",t:"Verify",d:"Issuer provenance, required proofs, policy and intent are checked."},{n:"05",t:"Consume",d:"An atomic durable spend decision prevents duplicate acceptance."}].map((x,i)=><motion.article key={x.n} initial={{opacity:0,y:18}} whileInView={{opacity:1,y:0}} viewport={{once:true,amount:.25}} transition={{delay:i*.07}}><span>{x.n}</span><div className="tn-step-line"/><h3>{x.t}</h3><p>{x.d}</p></motion.article>)}</div>
      <div className="tn-boundary-callout"><ShieldCheck size={20}/><p><strong>The thesis:</strong> cryptographic validity is not enough by itself. Authorization also needs scope, intent, provenance, and a state transition that is safe under concurrency.</p></div>
    </div></section>

    <section className="tn-adversary" id="adversary"><div className="tn-container">
      <div className="tn-section-intro"><div className="tn-eyebrow">THE ADVERSARY GETS A TURN</div><h2>Try to misuse the <em>authorization.</em></h2><p>Select an attack path. This is a conceptual explainer—not a live verifier or security guarantee.</p></div>
      <div className="tn-attack-lab"><div className="tn-attack-menu">{attackCases.map((a,i)=><button key={a.id} className={a.id===attackId?"active":""} onClick={()=>setAttackId(a.id)}><span>0{i+1}</span>{a.title}<ArrowRight size={15}/></button>)}</div><AnimatePresence mode="wait"><motion.div className="tn-attack-result" key={attack.id} initial={{opacity:0,y:12}} animate={{opacity:1,y:0}} exit={{opacity:0,y:-8}}><div className="tn-attack-icon"><AttackIcon size={27}/><span><X size={16}/></span></div><small>ATTACK ATTEMPT</small><h3>{attack.attempt}</h3><div className="tn-verdict"><Check size={16}/>{attack.verdict}</div><p>{attack.detail}</p></motion.div></AnimatePresence></div>
    </div></section>

    <section className="tn-evidence" id="evidence"><div className="tn-container">
      <div className="tn-section-intro"><div className="tn-eyebrow">SHOW YOUR WORK</div><h2>Research claims should have <em>receipts.</em></h2><p>Current repository-reported artifacts. They are not an external audit, production certification, or proof that every deployment property holds.</p></div>
      <div className="tn-evidence-grid"><article><span>FORMALIZATION</span><strong>{artifacts.lean.theoremCount}</strong><b>Lean theorems · {artifacts.lean.modules.length} modules</b><p>{artifacts.lean.sorryCount} <code>sorry</code> placeholders reported. Inspect theorem statements and axiom dependencies.</p><a href={base+"lean/TornNoteFormal"} target="_blank" rel="noreferrer">Browse Lean source <ArrowUpRight size={14}/></a></article><article><span>RUST WORKSPACE</span><strong>{artifacts.rustWorkspace.testsPassed}/{artifacts.rustWorkspace.testsPassed}</strong><b>Tests reported in GA snapshot</b><p>Workspace test status is a repository snapshot; reproduce it locally against the pinned commit.</p><a href={base+"rust"} target="_blank" rel="noreferrer">Inspect Rust crates <ArrowUpRight size={14}/></a></article><article><span>WIRE CONTRACT</span><strong>v1</strong><b>Frozen interoperability contract</b><p>Golden vectors and cross-runtime SDKs provide a concrete integration surface.</p><a href={base+"products/passwordless-sidecar/docs/WIRE_CONTRACT_V1.md"} target="_blank" rel="noreferrer">Read wire contract <ArrowUpRight size={14}/></a></article></div>
      <div className="tn-doc-grid">{links.map(([label,path])=><a key={path} href={base+path} target="_blank" rel="noreferrer">{label}<ArrowUpRight size={14}/></a>)}</div>
    </div></section>

    <section className="tn-honesty"><div className="tn-container tn-honesty-grid"><div><div className="tn-eyebrow">IMPORTANT CONTEXT</div><h2>Promising primitive.<br/><em>Not a finished trust ecosystem.</em></h2></div><div><p>Torn Note is an evolving cryptographic research and reference implementation. Formal proofs cover stated mathematical properties under their assumptions; tests and benchmarks cover the exercised implementation and environment. Neither substitutes for an independent cryptographic audit, production key custody, operational resilience, or multi-organization governance.</p><p>Tokenisation, government authentication and enterprise authorization are possible application directions—not universal replacements for blockchains, identity systems or existing standards today.</p></div></div></section>

    <section className="tn-next"><div className="tn-container"><div className="tn-eyebrow">GO DEEPER · OPEN THE LAB</div><h2>Don't take the narrative on faith.<br/><em>Inspect the protocol.</em></h2><p>Explore the animated protocol, local cryptographic sandboxes, deployment packaging and integration examples below.</p><div className="tn-cta-row"><a className="tn-button primary" href="https://github.com/darshanredkar11/torn-note-cryptography" target="_blank" rel="noreferrer">Repository <ArrowUpRight size={15}/></a><a className="tn-button quiet" href="identity-wallet/">Open identity wallet lab <ArrowRight size={15}/></a></div></div></section>

    <div className="tn-deep-dive"><div className="tn-container tn-deep-label"><span>TECHNICAL DEEP DIVE</span><span>Interactive modules retained from the project</span></div><ProtocolDiagram/><InteractiveSandboxes/><UseCasesAndBenchmarks/><DeployAndSdksSection/></div>
    <footer className="tn-footer"><div className="tn-container"><a className="tn-brand" href="#top"><span className="tn-brand-mark"><NoteMark/></span><span>TORN <i>NOTE</i></span></a><p>Finite authorization. Verifiable intent. Spend once.</p><a href="https://github.com/darshanredkar11/torn-note-cryptography" target="_blank" rel="noreferrer">Open source on GitHub <ArrowUpRight size={14}/></a></div></footer>
  </main>;
}
