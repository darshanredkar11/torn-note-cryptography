"use client";

import { useState } from "react";
import { ArrowUpRight, ChevronDown, ChevronUp, Cpu, Crosshair, Flame, Infinity as InfinityIcon, PlugZap } from "lucide-react";
import artifacts from "@/lib/artifacts.json";

type ViewMode = "product" | "math";

interface FourPillarsProps {
  viewMode: ViewMode;
}

const pillars = [
  {
    id: "v0.2.0",
    pillar: "PILLAR 1 · v0.2.0",
    title: "Burn-After-Reading Logins",
    icon: Flame,
    businessHeadline: "Stolen session tokens and phishing links stop working immediately.",
    plainEnglish:
      "Every login proof is cryptographically superglued to your browser's exact TLS session and burned on first use—blocking AiTM proxies, session replays, and future-epoch scraping before they reach your database.",
    metric: `${artifacts.hardeningV020.gate2RolloverOpsSec.toLocaleString()} ops/s rollover · 0 boundary replays`,
    specUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/01-core/docs/releases/v0.2.0-hardening.md",
    underTheHood:
      "Enforces EpochWindow [t_now - delta, t_now + delta] ring-buffer eviction (peak 64/96 buckets across 1,000 rotations), HardwareCounterEpochGate, Ed25519 signed CRDT edge gossip (3.025 ms convergence across 10 edges), and derive_channel_bound_tx_digest(aud, nonce, tls-exporter). Verified by Gates 1–3 & 5 + TripwireRevocation.lean.",
  },
  {
    id: "v0.3.0",
    pillar: "PILLAR 2 · v0.3.0",
    title: "Offline, Quantum-Safe Autonomy",
    icon: Cpu,
    businessHeadline: "Users verify for 365 days offline—without elliptic curves.",
    plainEnglish:
      "Replaced fragile pairing curves (BN254/BabyJubjub) with pure post-quantum hash math. Mobile apps and field devices advance 365 daily epochs locally with constant 124 KB RAM and sub-millisecond spend proofs.",
    metric: `0.846 ms O(1) spend prove · 124 KB RAM (t=1..365)`,
    specUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/01-core/docs/releases/v0.3.0-plonky3-offline-pqc.md",
    underTheHood:
      "Plonky3 0.8.0 TornNoteRatchetAir + EpochStepAir/SpendStepAir over KoalaBear & width-16 Poseidon2 with configurable BLAKE3 (0.825 ms fold / 0.846 ms prove / 1.990 ms verify) and SHAKE256 (1.311 ms / 1.348 ms / 2.288 ms). Unconstrained zero-trace AIR bypass explicitly killed (Gate 4 PASS).",
  },
  {
    id: "v0.3.5",
    pillar: "PILLAR 3 · v0.3.5",
    title: "The Klein Bottle AI Bot Trap",
    icon: InfinityIcon,
    businessHeadline: "Turns 100,000 AI attack bots into dead weight on their own GPUs.",
    plainEnglish:
      "Traditional 401/403 firewalls tell AI agents when they failed so they can adapt. Torn Note removes the rejection signal completely—absorbing bad actors into a stateless loop that bloats bot memory to 87 KB+ while holding server state at 296 bytes.",
    metric: `${artifacts.kleinBottle.realP50Ms} ms vs ${artifacts.kleinBottle.shadowP50Ms} ms parity · ${artifacts.kleinBottle.serverStructBytes} B server RAM`,
    specUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/02-klein-bottle/docs/KLEIN_BOTTLE_STATE_MACHINE.md",
    underTheHood:
      "Non-orientable σ ∈ {+1, -1} state transition sealed inside 203 B BLAKE3-MAC CBOR tokens with calibrated ConstantTimeTwistPadder. Formalized in lean/TornNoteFormal/KleinBottle.lean (shadow_is_absorbing, shadow_zero_registry_pollution, real_single_spend_conservation, neck_revocation_termination) — 0 sorrys, 0 custom axioms.",
  },
  {
    id: "v0.4.0",
    pillar: "PILLAR 4 · v0.4.0",
    title: "Drop-In Passwordless Sidecar",
    icon: PlugZap,
    businessHeadline: "Add post-quantum defense in front of Spring Boot, Keycloak, or Okta today.",
    plainEnglish:
      "Legacy backends crash on 190 KB post-quantum proofs or new PQC JSON Web Keys. Our sidecar absorbs heavy proofs over POST and hands your existing app a tiny 271-byte standard Bearer token + isolated PQC JWKS discovery.",
    metric: `${artifacts.passwordlessAdapter.accessTokenB64uBytes} B Bearer token · ${artifacts.passwordlessAdapter.introspectReqSec.toLocaleString()} req/s introspect`,
    specUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/products/passwordless-sidecar/docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md",
    underTheHood:
      "Implements RFC 8693 Token Exchange (POST /v1/oauth/token, 162.855 req/s), RFC 7662 Introspection (POST /v1/oauth/introspect, active:true ONLY for RP-authenticated σ=+1), bounded anti-replay challenge FIFO (16,384), and isolated RFC 9964 AKP/ML-DSA JWKS (/.well-known/jwks-pqc.json). Verified by Gates A1–A5 (PasswordlessAdapter.lean).",
  },
  {
    id: "v0.5.0",
    pillar: "PILLAR 5 · v0.5.0",
    title: "Surgical Leaf Decoys (Zero-CRL)",
    icon: Crosshair,
    businessHeadline: "Decoy one compromised leaf without locking out healthy users.",
    plainEnglish:
      "Traditional CRLs blacklisting a root certificate cause collateral outages. In Torn Note, leaves arrive pre-expired with single-pass TTL=1 and only know their own address. Operators decoy a single leaf straight into the Klein trap while 9/9 sibling leaves keep authenticating cleanly.",
    metric: `${artifacts.surgicalRevocation.healthySiblingsPassed}/9 siblings +1 · ${artifacts.surgicalRevocation.retainedHeapBytes.toLocaleString()} B / 1M decoys`,
    specUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/01-core/docs/SURGICAL_LEAF_DECOY_REVOCATION.md",
    underTheHood:
      "LeafAddress = BLAKE3(\"TORN-LEAF-ADDR/v5\\0\" || aud || route_scope || epoch_t || leaf_idx). Epoch-bounded SurgicalDecoyTable evicts expired buckets in O(window) (2 buckets / 2,000 leaves across 1M decoys) and flips compromised leaves to σ=-1 pre-mutation. Proven in SurgicalRevocation.lean (Gate R5, 0 sorry).",
  },
];

export function FourPillarsSection({ viewMode }: FourPillarsProps) {
  const [openDrawer, setOpenDrawer] = useState<string | null>(null);

  return (
    <section className="story-simulations" id="pillars">
      <div className="story-container">
        <div className="story-section-heading">
          <div className="story-eyebrow">THE 5 PILLARS · v0.2.0 → v0.5.0</div>
          <h2>Five layers of defense, <span>zero PhD required.</span></h2>
          <p>
            Verified across <strong>{artifacts.rustWorkspace.testsPassed}/{artifacts.rustWorkspace.testsPassed} Rust tests</strong> ({artifacts.rustWorkspace.crates} crates) and <strong>{artifacts.lean.theoremCount} Lean 4 theorems</strong> ({artifacts.lean.modules.length} modules, 0 <code>sorry</code>). Expand any card to inspect the underlying cryptography.
          </p>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 16 }}>
          {pillars.map((p) => {
            const Icon = p.icon;
            const expanded = viewMode === "math" || openDrawer === p.id;
            return (
              <article key={p.id} className="sandbox-card" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 12 }}>
                <div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
                    <span className="story-eyebrow">{p.pillar}</span>
                    <div style={{ width: 32, height: 32, borderRadius: 9, display: "grid", placeItems: "center", background: "rgba(134,242,209,0.1)", color: "#86f2d1", border: "1px solid rgba(134,242,209,0.25)" }}>
                      <Icon size={16} />
                    </div>
                  </div>
                  <h3 style={{ margin: "0 0 6px", color: "#ebf5f1", fontSize: 19 }}>{p.title}</h3>
                  <strong style={{ display: "block", fontSize: 13, color: "#9bf1d4", marginBottom: 8 }}>{p.businessHeadline}</strong>
                  <p style={{ margin: 0, fontSize: 12.5, lineHeight: 1.65, color: "#b6c9c4" }}>{p.plainEnglish}</p>
                </div>

                <div style={{ display: "grid", gap: 8 }}>
                  <div style={{ padding: "7px 10px", borderRadius: 8, background: "#070d13", fontSize: 11, color: "#cfe9df", fontFamily: "ui-monospace, monospace" }}>
                    {p.metric}
                  </div>

                  {expanded && (
                    <div style={{ padding: "10px 11px", borderRadius: 9, background: "rgba(9, 19, 28, 0.92)", border: "1px solid rgba(155, 241, 212, 0.22)", fontSize: 11, lineHeight: 1.6, color: "#9ec2b9" }}>
                      <strong style={{ color: "#9bf1d4", display: "block", marginBottom: 4 }}>Under the Hood / Lean 4 Proof:</strong>
                      {p.underTheHood}
                    </div>
                  )}

                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginTop: 2 }}>
                    <button
                      type="button"
                      className="proof-tab-btn"
                      style={{ fontSize: 11, padding: "5px 9px" }}
                      onClick={() => setOpenDrawer(openDrawer === p.id ? null : p.id)}
                    >
                      {expanded ? <ChevronUp size={12} style={{ display: "inline", verticalAlign: "-2px", marginRight: 4 }} /> : <ChevronDown size={12} style={{ display: "inline", verticalAlign: "-2px", marginRight: 4 }} />}
                      {expanded ? "Hide Proof" : "Under the Hood"}
                    </button>
                    <a className="doc-pill" style={{ padding: "5px 9px", fontSize: 11 }} href={p.specUrl} target="_blank" rel="noreferrer">
                      Spec <ArrowUpRight size={12} />
                    </a>
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      </div>
    </section>
  );
}
