"use client";

import { useState } from "react";
import { ArrowUpRight, Infinity as InfinityIcon, ShieldAlert, ShieldCheck } from "lucide-react";
import artifacts from "@/lib/artifacts.json";

export function KleinBottleSection() {
  const kb = artifacts.kleinBottle;
  const [depth, setDepth] = useState(4);
  const [mode, setMode] = useState<"shadow" | "real">("shadow");

  const activePoint = kb.depthCurve.find((d) => d.depth === depth) ?? kb.depthCurve[4];
  const neckActive = mode === "shadow" && depth >= kb.neckDepth;

  return (
    <section className="story-protocol-suite" id="klein-bottle-depth">
      <div className="story-container">
        <div className="protocol-box">
          <div className="protocol-top-bar">
            <div>
              <div className="story-eyebrow">v{kb.version} PRE-ADAPTER ACTIVE DEFENSE · KLEIN BOTTLE STATE MACHINE</div>
              <h2 style={{ margin: "6px 0 4px", color: "#ebf5f1", fontSize: 28, letterSpacing: "-0.02em" }}>
                No <code>401 / 403</code> walls. Just a one-sided non-orientable surface.
              </h2>
            </div>
            <div className="protocol-controls">
              <button
                type="button"
                className={mode === "real" ? "proof-tab-btn active" : "proof-tab-btn"}
                onClick={() => setMode("real")}
              >
                <ShieldCheck size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 5 }} />
                σ = +1 (Valid Plonky3 VP)
              </button>
              <button
                type="button"
                className={mode === "shadow" ? "proof-tab-btn active" : "proof-tab-btn"}
                onClick={() => setMode("shadow")}
              >
                <ShieldAlert size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 5 }} />
                σ = -1 (Bot / Forged Probe)
              </button>
            </div>
          </div>

          <p className="protocol-sub">
            Traditional IAM leaks binary rejection oracles and fast-fail timing channels to autonomous AI bots. Torn Note&apos;s total transition function maps every request to identical CBOR wire envelopes (<strong>{kb.tokenWireBytes} B</strong> token · <strong>{kb.challengeWireBytes} B</strong> initial challenge), while twisting probes onto a stateless O(1) shadow manifold that expands O(N) synthetic context until self-intersecting at the Neck (d = {kb.neckDepth}).
          </p>

          <div className="sandbox-grid" style={{ marginTop: 18 }}>
            <div className="protocol-detail-card">
              <div className="story-eyebrow" style={{ marginBottom: 10 }}>TOPOLOGY &amp; TIMING ORACLE COMPARISON</div>
              <svg viewBox="0 0 600 220" className="protocol-svg" style={{ minWidth: 0 }} aria-label="Sphere 403 Wall vs Klein Bottle Non-Orientable Manifold">
                <rect x="8" y="8" width="275" height="204" rx="14" fill="#091118" stroke="rgba(255,120,120,0.28)" />
                <text x="24" y="34" fill="#ff9f9f" fontSize="12" fontWeight="700">TRADITIONAL SPHERE IAM (ORACLE)</text>
                <circle cx="105" cy="118" r="54" fill="rgba(255,100,100,0.06)" stroke="#ff7c7c" strokeDasharray="4 4" strokeWidth="1.5" />
                <text x="72" y="122" fill="#e6efec" fontSize="11">401 / 403 WALL</text>
                <path d="M 190 95 L 155 108" stroke="#ff7c7c" strokeWidth="2" />
                <text x="172" y="86" fill="#ff9f9f" fontSize="10">Fast-Fail 0.02 ms</text>
                <text x="24" y="196" fill="#9fb0ac" fontSize="10">Bots hill-climb &amp; fuzz rejection signals</text>

                <rect x="304" y="8" width="288" height="204" rx="14" fill="#09131c" stroke="rgba(155,241,212,0.34)" />
                <text x="320" y="34" fill="#9bf1d4" fontSize="12" fontWeight="700">TORN NOTE v0.3.5 KLEIN MANIFOLD</text>
                <path
                  d="M 340 120 C 340 68, 430 68, 448 118 C 466 168, 558 168, 558 115 C 558 75, 495 75, 462 115 C 425 160, 340 165, 340 120 Z"
                  fill="none"
                  stroke={mode === "real" ? "#9bf1d4" : "#f7c77c"}
                  strokeWidth="2.5"
                />
                <circle cx={mode === "real" ? 378 : 522} cy="116" r="7" fill={mode === "real" ? "#9bf1d4" : "#f7c77c"} />
                <text x="320" y="62" fill="#9bf1d4" fontSize="10">σ=+1 p50={kb.realP50Ms}ms · p95={kb.realP95Ms}ms</text>
                <text x="320" y="182" fill="#f7c77c" fontSize="10">σ=-1 p50={kb.shadowP50Ms}ms · p95={kb.shadowP95Ms}ms (padder)</text>
                <text x="320" y="198" fill="#9fb0ac" fontSize="10">203 B token &amp; 416 B challenge identically</text>
              </svg>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginTop: 14 }}>
                <div style={{ padding: "10px 12px", borderRadius: 10, background: "rgba(7,13,19,0.8)", border: "1px solid rgba(178,214,207,0.14)" }}>
                  <div style={{ fontSize: 10, color: "#8ba19c", textTransform: "uppercase" }}>110,000-Req Swarm Throughput</div>
                  <strong style={{ color: "#9bf1d4", fontSize: 15 }}>{kb.swarmThroughputReqSec.toLocaleString()} req/s</strong>
                </div>
                <div style={{ padding: "10px 12px", borderRadius: 10, background: "rgba(7,13,19,0.8)", border: "1px solid rgba(178,214,207,0.14)" }}>
                  <div style={{ fontSize: 10, color: "#8ba19c", textTransform: "uppercase" }}>Nullifier Delta / Server RAM</div>
                  <strong style={{ color: "#9bf1d4", fontSize: 15 }}>{kb.registryNullifierDelta} writes · {kb.serverStructBytes} B (O(1))</strong>
                </div>
              </div>
              <div style={{ marginTop: 10, padding: "10px 12px", borderRadius: 10, background: "rgba(7,13,19,0.8)", border: "1px solid rgba(155,241,212,0.18)", fontSize: 11, color: "#cfe0dc" }}>
                <strong style={{ color: "#9bf1d4" }}>Gate K5 Verified (Lean 4 · KleinBottle.lean):</strong>{" "}
                <code>shadow_is_absorbing</code> · <code>shadow_zero_registry_pollution</code> · <code>real_single_spend_conservation</code> · <code>neck_revocation_termination</code> (<code>0 sorry</code>, <code>0</code> custom axioms)
              </div>
            </div>

            <div className="protocol-detail-card">
              <div className="story-eyebrow" style={{ marginBottom: 8 }}>INTERACTIVE LABYRINTH DEPTH &amp; NECK EXPLORER (d = 0..10)</div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 14 }}>
                {kb.depthCurve.map((pt) => (
                  <button
                    key={pt.depth}
                    type="button"
                    onClick={() => setDepth(pt.depth)}
                    className={depth === pt.depth ? "proof-tab-btn active" : "proof-tab-btn"}
                    style={{ padding: "5px 9px", fontSize: 11 }}
                  >
                    d={pt.depth}{pt.depth === kb.neckDepth ? " (Neck)" : ""}
                  </button>
                ))}
              </div>

              <div style={{ display: "grid", gap: 8, fontSize: 12, color: "#cfe0dc" }}>
                <div style={{ display: "flex", justifyContent: "space-between", padding: "8px 10px", borderRadius: 8, background: "#070d13" }}>
                  <span>Internal Manifold Orientation</span>
                  <code style={{ color: mode === "real" ? "#9bf1d4" : "#f7c77c" }}>
                    {mode === "real" ? "σ = +1 (Real Authenticated)" : "σ = -1 (Shadow Labyrinth)"}
                  </code>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", padding: "8px 10px", borderRadius: 8, background: "#070d13" }}>
                  <span>Server Per-Bot Session State</span>
                  <code style={{ color: "#9bf1d4" }}>0 B (stateless K_trap MAC, {kb.serverStructBytes} B struct)</code>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", padding: "8px 10px", borderRadius: 8, background: "#070d13" }}>
                  <span>Step / Cumulative Payload Forced to Bot</span>
                  <code style={{ color: mode === "shadow" ? "#f7c77c" : "#9bf1d4" }}>
                    {mode === "real"
                      ? `256 B scope (${kb.challengeWireBytes} B constant)`
                      : `${activePoint.stepBytes.toLocaleString()} B step · ${activePoint.cumulativeBytes.toLocaleString()} B total`}
                  </code>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", padding: "8px 10px", borderRadius: 8, background: "#070d13" }}>
                  <span>The &ldquo;Neck&rdquo; (TrustLog + RevocationDeltaFilter)</span>
                  <code style={{ color: neckActive ? "#ff9f9f" : "#8ba19c" }}>
                    {neckActive
                      ? `TRIGGERED at d=${depth} >= ${kb.neckDepth} (C0 Flagged)`
                      : mode === "real"
                        ? "Never triggered (legitimate spend)"
                        : `Armed at d >= ${kb.neckDepth}`}
                  </code>
                </div>
              </div>

              <div className="sim-cmd-bar" style={{ marginTop: 12 }}>
                $ cd rust &amp;&amp; SEED={kb.seed} cargo run --offline --release --example klein_bench
              </div>
              <div className="doc-pills" style={{ marginTop: 10 }}>
                <a
                  className="doc-pill"
                  href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/02-klein-bottle/docs/KLEIN_BOTTLE_STATE_MACHINE.md"
                  target="_blank"
                  rel="noreferrer"
                >
                  <InfinityIcon size={13} style={{ marginRight: 4 }} /> Klein Bottle Spec &amp; Benchmarks <ArrowUpRight size={13} />
                </a>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
