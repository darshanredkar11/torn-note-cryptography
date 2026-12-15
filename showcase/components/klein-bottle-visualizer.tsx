"use client";

import { useEffect, useRef, useState } from "react";
import { ArrowUpRight, Flame, Pause, Play, ShieldAlert, ShieldCheck } from "lucide-react";
import artifacts from "@/lib/artifacts.json";

type ViewMode = "product" | "math";

interface KleinBottleVisualizerProps {
  viewMode: ViewMode;
}

interface Particle {
  id: number;
  kind: "real" | "bot";
  u: number;
  vOffset: number;
  speed: number;
  loops: number;
  retrying: boolean;
  bounceT: number;
}

export function KleinBottleVisualizer({ viewMode }: KleinBottleVisualizerProps) {
  const kb = artifacts.kleinBottle;
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [playing, setPlaying] = useState(true);
  const [defenseMode, setDefenseMode] = useState<"klein" | "wall403">("klein");
  const [swarmBoostUntil, setSwarmBoostUntil] = useState<number>(0);

  // Synchronized React HUD state updated smoothly from animation loop (~10 Hz)
  const [hud, setHud] = useState({
    maxBotDepth: 4,
    botStepBytes: 6304,
    botCumulativeBytes: 13856,
    neckPulse: true,
    realExits: 18,
    botsTrapped: 42,
    wallRetries: 0,
  });

  const simRef = useRef({
    angle: 0.4,
    particles: [] as Particle[],
    nextId: 1,
    realExits: 18,
    botsTrapped: 42,
    wallRetries: 0,
    lastHudMs: 0,
    neckFlashMs: 0,
  });

  // Seed initial particles
  useEffect(() => {
    const s = simRef.current;
    if (s.particles.length === 0) {
      for (let i = 0; i < 6; i++) {
        s.particles.push({
          id: s.nextId++,
          kind: "real",
          u: (i / 6) * Math.PI * 1.4,
          vOffset: (i % 3) * 0.35 - 0.35,
          speed: 0.017,
          loops: 0,
          retrying: false,
          bounceT: 0,
        });
      }
      for (let i = 0; i < 16; i++) {
        s.particles.push({
          id: s.nextId++,
          kind: "bot",
          u: (i / 16) * Math.PI * 2,
          vOffset: ((i % 5) - 2) * 0.25,
          speed: 0.022 + (i % 4) * 0.004,
          loops: i % 10,
          retrying: false,
          bounceT: 0,
        });
      }
    }
  }, []);

  function triggerSwarm() {
    const now = performance.now();
    setSwarmBoostUntil(now + 4500);
    setPlaying(true);
    const s = simRef.current;
    for (let i = 0; i < 18; i++) {
      s.particles.push({
        id: s.nextId++,
        kind: "bot",
        u: (i * 0.19) % 1.1,
        vOffset: ((i % 7) - 3) * 0.22,
        speed: 0.026 + (i % 3) * 0.005,
        loops: 0,
        retrying: false,
        bounceT: 0,
      });
    }
    if (s.particles.length > 70) {
      // Cap total rendered particles cleanly while keeping real green users represented
      const reals = s.particles.filter((p) => p.kind === "real").slice(0, 8);
      const bots = s.particles.filter((p) => p.kind === "bot").slice(-44);
      s.particles = [...reals, ...bots];
    }
  }

  useEffect(() => {
    let raf = 0;

    // Parametric 3D Figure-8 Klein bottle surface embedding
    function kleinPoint(u: number, v: number, r = 2.15): [number, number, number] {
      const cosHalfU = Math.cos(u * 0.5);
      const sinHalfU = Math.sin(u * 0.5);
      const sinV = Math.sin(v);
      const sin2V = Math.sin(2 * v);
      const factor = r + cosHalfU * sinV - sinHalfU * sin2V;
      const x = factor * Math.cos(u);
      const y = factor * Math.sin(u);
      const z = sinHalfU * sinV + cosHalfU * sin2V;
      return [x, y, z];
    }

    function project(
      [x, y, z]: [number, number, number],
      angle: number,
      w: number,
      h: number
    ): [number, number, number] {
      // Tilt and gentle 3D rotation
      const tilt = 0.52;
      const x1 = x * Math.cos(angle) - y * Math.sin(angle);
      const y1 = x * Math.sin(angle) + y * Math.cos(angle);
      const y2 = y1 * Math.cos(tilt) - z * Math.sin(tilt);
      const z2 = y1 * Math.sin(tilt) + z * Math.cos(tilt);
      const scale = Math.min(w, h) * 0.145;
      const persp = 6.2 / (6.2 - z2 * 0.45);
      return [w * 0.5 + x1 * scale * persp, h * 0.5 + y2 * scale * persp, z2];
    }

    const render = (now: number) => {
      const canvas = canvasRef.current;
      if (canvas) {
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        const rect = canvas.getBoundingClientRect();
        const targetW = Math.max(320, Math.floor(rect.width * dpr));
        const targetH = Math.max(240, Math.floor(rect.height * dpr));
        if (canvas.width !== targetW || canvas.height !== targetH) {
          canvas.width = targetW;
          canvas.height = targetH;
        }
        const ctx = canvas.getContext("2d");
        if (ctx) {
          ctx.save();
          ctx.scale(dpr, dpr);
          const w = rect.width;
          const h = rect.height;

          ctx.fillStyle = "#060d14";
          ctx.fillRect(0, 0, w, h);

          // Subtle technical background grid
          ctx.strokeStyle = "rgba(134, 242, 209, 0.045)";
          ctx.lineWidth = 1;
          for (let gx = 0; gx < w; gx += 32) {
            ctx.beginPath();
            ctx.moveTo(gx, 0);
            ctx.lineTo(gx, h);
            ctx.stroke();
          }
          for (let gy = 0; gy < h; gy += 32) {
            ctx.beginPath();
            ctx.moveTo(0, gy);
            ctx.lineTo(w, gy);
            ctx.stroke();
          }

          const s = simRef.current;
          if (playing) {
            s.angle += 0.0045;
          }

          if (defenseMode === "klein") {
            // Draw wireframe u/v ribs of the Figure-8 Klein bottle
            const uSteps = 44;
            const vSteps = 16;

            for (let iu = 0; iu < uSteps; iu++) {
              const u = (iu / uSteps) * Math.PI * 2;
              const isTwistSeam = Math.abs(u - Math.PI) < 0.22;
              const isNeck = Math.abs(u - Math.PI * 1.45) < 0.26;
              ctx.beginPath();
              for (let iv = 0; iv <= vSteps; iv++) {
                const v = (iv / vSteps) * Math.PI * 2;
                const [px, py] = project(kleinPoint(u, v), s.angle, w, h);
                if (iv === 0) ctx.moveTo(px, py);
                else ctx.lineTo(px, py);
              }
              ctx.strokeStyle = isNeck
                ? "rgba(247, 199, 124, 0.55)"
                : isTwistSeam
                  ? "rgba(255, 118, 136, 0.35)"
                  : "rgba(134, 242, 209, 0.14)";
              ctx.lineWidth = isNeck ? 1.8 : 1;
              ctx.stroke();
            }

            for (let iv = 0; iv < vSteps; iv += 2) {
              const v = (iv / vSteps) * Math.PI * 2;
              ctx.beginPath();
              for (let iu = 0; iu <= uSteps; iu++) {
                const u = (iu / uSteps) * Math.PI * 2;
                const [px, py] = project(kleinPoint(u, v), s.angle, w, h);
                if (iu === 0) ctx.moveTo(px, py);
                else ctx.lineTo(px, py);
              }
              ctx.strokeStyle = "rgba(122, 185, 224, 0.16)";
              ctx.lineWidth = 1;
              ctx.stroke();
            }

            // Highlight 180-deg Twist and Self-Intersection Neck anchors
            const [twistX, twistY] = project(kleinPoint(Math.PI, Math.PI * 0.4), s.angle, w, h);
            const [neckX, neckY] = project(kleinPoint(Math.PI * 1.45, Math.PI * 0.5), s.angle, w, h);
            const [entryX, entryY] = project(kleinPoint(0.2, 0.5), s.angle, w, h);

            const neckFlashing = now - s.neckFlashMs < 1400;
            if (neckFlashing) {
              const glow = ctx.createRadialGradient(neckX, neckY, 2, neckX, neckY, 34);
              glow.addColorStop(0, "rgba(255, 165, 92, 0.72)");
              glow.addColorStop(1, "rgba(255, 165, 92, 0)");
              ctx.fillStyle = glow;
              ctx.beginPath();
              ctx.arc(neckX, neckY, 34, 0, Math.PI * 2);
              ctx.fill();
            }

            // Advance & render particle streams
            let topDepth = 0;
            for (const p of s.particles) {
              if (playing) {
                p.u += p.speed;
                if (p.kind === "real") {
                  if (p.u >= Math.PI * 1.35) {
                    p.u = 0.08;
                    s.realExits += 1;
                  }
                } else {
                  if (p.u >= Math.PI * 2) {
                    p.u -= Math.PI * 2;
                    p.loops = Math.min(10, p.loops + 1);
                    if (p.loops >= kb.neckDepth) {
                      s.neckFlashMs = now;
                      s.botsTrapped += 1;
                    }
                    if (p.loops === 10 && s.particles.length > 26) {
                      p.loops = 1;
                    }
                  }
                }
              }
              if (p.kind === "bot" && p.loops > topDepth) {
                topDepth = p.loops;
              }

              const v = p.kind === "real" ? 0.55 + p.vOffset : Math.PI + p.u * 0.5 + p.vOffset;
              const [px, py] = project(kleinPoint(p.u, v), s.angle, w, h);

              if (p.kind === "real") {
                ctx.fillStyle = "#86f2d1";
                ctx.shadowColor = "#86f2d1";
                ctx.shadowBlur = 10;
                ctx.beginPath();
                ctx.arc(px, py, 4.2, 0, Math.PI * 2);
                ctx.fill();
              } else {
                const rad = Math.min(9.5, 3.2 + p.loops * 0.62);
                ctx.fillStyle = p.loops >= kb.neckDepth ? "#ff9b6b" : "#ff6b7d";
                ctx.shadowColor = "#ff6b7d";
                ctx.shadowBlur = 10 + p.loops;
                ctx.beginPath();
                ctx.arc(px, py, rad, 0, Math.PI * 2);
                ctx.fill();
              }
              ctx.shadowBlur = 0;
            }

            // Clean geometry labels
            ctx.font = "600 10px ui-monospace, SFMono-Regular, monospace";
            ctx.fillStyle = "#9bf1d4";
            ctx.fillText("ENTRY -> σ = +1 REAL", Math.max(12, entryX - 55), Math.max(20, entryY - 14));
            ctx.fillStyle = "#ff9fb0";
            ctx.fillText("180° TWIST (NO 403)", Math.min(w - 135, Math.max(12, twistX - 45)), Math.max(20, twistY - 12));
            ctx.fillStyle = neckFlashing ? "#ffd28f" : "#efc48c";
            ctx.fillText("NECK (d=4 -> CRL REVOKE)", Math.min(w - 165, Math.max(12, neckX - 60)), Math.min(h - 14, neckY + 22));

            if (now - s.lastHudMs > 120) {
              s.lastHudMs = now;
              const pt = kb.depthCurve.find((d) => d.depth === topDepth) ?? kb.depthCurve[4];
              setHud({
                maxBotDepth: pt.depth,
                botStepBytes: pt.stepBytes,
                botCumulativeBytes: pt.cumulativeBytes,
                neckPulse: neckFlashing || pt.depth >= kb.neckDepth,
                realExits: s.realExits,
                botsTrapped: s.botsTrapped,
                wallRetries: s.wallRetries,
              });
            }
          } else {
            // Traditional 403 Wall comparison mode
            const wallX = w * 0.56;
            ctx.strokeStyle = "#ff6b7d";
            ctx.lineWidth = 3;
            ctx.setLineDash([7, 5]);
            ctx.beginPath();
            ctx.moveTo(wallX, 28);
            ctx.lineTo(wallX, h - 28);
            ctx.stroke();
            ctx.setLineDash([]);

            ctx.fillStyle = "rgba(255, 107, 125, 0.12)";
            ctx.fillRect(wallX, 28, w - wallX - 24, h - 56);
            ctx.font = "700 11px ui-monospace, monospace";
            ctx.fillStyle = "#ff9fb0";
            ctx.fillText("HTTP 401 / 403 WALL", wallX - 66, 20);
            ctx.fillStyle = "#9fb2ad";
            ctx.font = "500 11px Inter, sans-serif";
            ctx.fillText("Bots bounce in 0.02 ms, read oracle, mutate & retry", 24, h - 16);

            for (const p of s.particles) {
              if (playing) {
                if (p.kind === "real") {
                  p.u += p.speed * 0.65;
                  if (p.u > 2.2) {
                    p.u = 0.05;
                    s.realExits += 1;
                  }
                } else {
                  if (!p.retrying) {
                    p.u += p.speed * 1.1;
                    if (p.u >= 1.1) {
                      p.retrying = true;
                      s.wallRetries += 1;
                    }
                  } else {
                    p.u -= p.speed * 1.35;
                    if (p.u <= 0.1) {
                      p.retrying = false;
                    }
                  }
                }
              }
              const laneY = 46 + ((p.id * 29) % (h - 92));
              if (p.kind === "real") {
                const px = 28 + (p.u / 2.2) * (w - 64);
                ctx.fillStyle = "#86f2d1";
                ctx.beginPath();
                ctx.arc(px, laneY, 4.2, 0, Math.PI * 2);
                ctx.fill();
              } else {
                const px = 28 + (Math.min(1.1, p.u) / 1.1) * (wallX - 38);
                ctx.fillStyle = p.retrying ? "#ffd28f" : "#ff6b7d";
                ctx.beginPath();
                ctx.arc(px, laneY, 4.8, 0, Math.PI * 2);
                ctx.fill();
              }
            }

            if (now - s.lastHudMs > 120) {
              s.lastHudMs = now;
              setHud((prev) => ({
                ...prev,
                realExits: s.realExits,
                wallRetries: s.wallRetries,
              }));
            }
          }

          ctx.restore();
        }
      }
      raf = requestAnimationFrame(render);
    };

    raf = requestAnimationFrame(render);
    return () => cancelAnimationFrame(raf);
  }, [playing, defenseMode, kb.depthCurve, kb.neckDepth]);

  const swarmActive = performance.now() < swarmBoostUntil;
  const botPct = Math.min(100, Math.round((hud.botCumulativeBytes / kb.botCumulativeDepth10Bytes) * 100));

  return (
    <section className="story-protocol-suite" id="klein-bottle">
      <div className="story-container">
        <div className="protocol-box">
          <div className="protocol-top-bar">
            <div>
              <div className="story-eyebrow">INTERACTIVE GEOMETRY · THE KLEIN BOTTLE BOT TRAP (v{kb.version})</div>
              <h2 style={{ margin: "6px 0 4px", color: "#ebf5f1", fontSize: 28, letterSpacing: "-0.02em" }}>
                Why block bots with a <code>403</code> wall when you can absorb them?
              </h2>
            </div>
            <div className="protocol-controls" style={{ flexWrap: "wrap" }}>
              <button
                type="button"
                className={defenseMode === "klein" ? "proof-tab-btn active" : "proof-tab-btn"}
                onClick={() => setDefenseMode("klein")}
              >
                <ShieldCheck size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 5 }} />
                Klein Bottle Trap
              </button>
              <button
                type="button"
                className={defenseMode === "wall403" ? "proof-tab-btn active" : "proof-tab-btn"}
                onClick={() => setDefenseMode("wall403")}
              >
                <ShieldAlert size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 5 }} />
                Traditional 403 Wall
              </button>
              <button
                type="button"
                className="proof-tab-btn"
                onClick={() => setPlaying((p) => !p)}
              >
                {playing ? <Pause size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 4 }} /> : <Play size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 4 }} />}
                {playing ? "Pause" : "Play"}
              </button>
              <button
                type="button"
                className="proof-tab-btn active"
                style={{ background: "rgba(255, 107, 125, 0.16)", borderColor: "rgba(255, 107, 125, 0.55)", color: "#ffb8c1" }}
                onClick={triggerSwarm}
              >
                <Flame size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 4 }} />
                {swarmActive ? "Swarm Active..." : "Launch AI Bot Swarm"}
              </button>
            </div>
          </div>

          <p className="protocol-sub">
            <strong>Plain English:</strong> A Klein bottle has no inside and no outside. We wired that exact geometry into our login verifier. Real users (emerald green) exit cleanly in <code>{kb.realP50Ms} ms</code> with a <code>{artifacts.passwordlessAdapter.accessTokenB64uBytes} B</code> session token. Forged AI bots (crimson red) hit zero rejection walls—sliding continuously deeper onto the Shadow Manifold while your server stays flat at <strong>{kb.serverStructBytes} B</strong>.
          </p>

          <div className="sandbox-grid" style={{ marginTop: 18 }}>
            <div className="protocol-detail-card" style={{ padding: 14 }}>
              <canvas
                ref={canvasRef}
                style={{ width: "100%", height: 320, display: "block", borderRadius: 12, border: "1px solid rgba(155, 241, 212, 0.18)" }}
                aria-label="Live 60fps 2.5D Figure-8 Klein bottle login geometry animation"
              />
              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 10, marginTop: 10, fontSize: 11, color: "#9fb5b0" }}>
                <span><strong style={{ color: "#86f2d1" }}>● Emerald:</strong> Real Users (&sigma; = +1) &middot; {hud.realExits} clean logins</span>
                <span>
                  <strong style={{ color: "#ff6b7d" }}>● Crimson:</strong>{" "}
                  {defenseMode === "klein" ? `AI Bots (σ = -1) · ${hud.botsTrapped} absorbed` : `Bounced Oracle Retries · ${hud.wallRetries}`}
                </span>
              </div>
            </div>

            <div className="protocol-detail-card">
              <div className="story-eyebrow" style={{ marginBottom: 10 }}>LIVE RESOURCE ASYMMETRY HUD</div>

              <div style={{ display: "grid", gap: 12 }}>
                <div style={{ padding: "12px 14px", borderRadius: 10, background: "#070d13", border: "1px solid rgba(255, 107, 125, 0.25)" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, color: "#ffb8c1", marginBottom: 6 }}>
                    <span>Bot Context / Memory Exhausting (d = {hud.maxBotDepth} / 10)</span>
                    <strong>{hud.botCumulativeBytes.toLocaleString()} B / {kb.botCumulativeDepth10Bytes.toLocaleString()} B</strong>
                  </div>
                  <div className="bar-track" style={{ height: 10 }}>
                    <div
                      className="bar-fill gold"
                      style={{
                        width: `${defenseMode === "klein" ? botPct : 14}%`,
                        background: "linear-gradient(90deg, #ff6b7d, #ffae6b)",
                      }}
                    />
                  </div>
                  <div style={{ fontSize: 11, color: "#9fb0ac", marginTop: 6 }}>
                    {defenseMode === "klein"
                      ? `Synthetic challenge step size: ${hud.botStepBytes.toLocaleString()} B · grows O(2^d) in attacker heap`
                      : "Traditional 403 stops at 0 B — bot immediately learns to mutate its prompt or IP"}
                  </div>
                </div>

                <div style={{ padding: "12px 14px", borderRadius: 10, background: "#070d13", border: "1px solid rgba(134, 242, 209, 0.25)" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, color: "#9bf1d4", marginBottom: 6 }}>
                    <span>Server Session State Meter (110,000 Swarm Requests)</span>
                    <strong>{kb.serverStructBytes} B Flat &middot; {kb.registryNullifierDelta} DB Writes</strong>
                  </div>
                  <div className="bar-track" style={{ height: 10 }}>
                    <div className="bar-fill" style={{ width: "4%" }} />
                  </div>
                  <div style={{ fontSize: 11, color: "#9fb0ac", marginTop: 6 }}>
                    Stateless <code>K_trap</code> MAC token verification · {kb.swarmThroughputReqSec.toLocaleString()} req/s verified in <code>--release</code>
                  </div>
                </div>

                <div
                  style={{
                    padding: "11px 14px",
                    borderRadius: 10,
                    background: hud.neckPulse && defenseMode === "klein" ? "rgba(247, 199, 124, 0.14)" : "#070d13",
                    border: hud.neckPulse && defenseMode === "klein" ? "1px solid rgba(247, 199, 124, 0.65)" : "1px solid rgba(178, 214, 207, 0.14)",
                    transition: "all 0.25s ease",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 11 }}>
                    <strong style={{ color: hud.neckPulse && defenseMode === "klein" ? "#ffd28f" : "#9fb5b0" }}>
                      {hud.neckPulse && defenseMode === "klein"
                        ? "Neck Triggered → Auto-Revoked Across All Edge Nodes"
                        : `Self-Intersection Neck Armed at Depth d >= ${kb.neckDepth}`}
                    </strong>
                    <span className="bug-pill">d = {kb.neckDepth}</span>
                  </div>
                  <p style={{ margin: "5px 0 0", fontSize: 11, color: "#9fb0ac" }}>
                    Once a probing session loops past depth 4, the verifier automatically logs signed telemetry and revokes the attacker&apos;s root batch commitment globally.
                  </p>
                </div>

                {viewMode === "math" && (
                  <div style={{ padding: "10px 12px", borderRadius: 10, background: "rgba(10, 20, 30, 0.9)", border: "1px solid rgba(155, 241, 212, 0.22)", fontSize: 11, color: "#cfe0dc" }}>
                    <strong>Math &amp; Proofs Mode:</strong>{" "}
                    <code>σ = +1</code> (<code>p50={kb.realP50Ms}ms, p95={kb.realP95Ms}ms</code>) vs{" "}
                    <code>σ = -1</code> (<code>p50={kb.shadowP50Ms}ms, p95={kb.shadowP95Ms}ms</code>) ·{" "}
                    Lean 4 <code>KleinBottle.lean</code>: <code>shadow_is_absorbing</code>, <code>shadow_zero_registry_pollution</code>, <code>real_single_spend_conservation</code>, <code>neck_revocation_termination</code>.
                  </div>
                )}
              </div>

              <div className="doc-pills" style={{ marginTop: 12 }}>
                <a
                  className="doc-pill"
                  href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/02-klein-bottle/docs/KLEIN_BOTTLE_STATE_MACHINE.md"
                  target="_blank"
                  rel="noreferrer"
                >
                  Klein Bottle Spec &amp; Benchmarks <ArrowUpRight size={13} />
                </a>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
