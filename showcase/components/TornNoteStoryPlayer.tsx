"use client";

import { useEffect, useRef, useState } from "react";
import { Pause, Play, RotateCcw, Sparkles } from "lucide-react";

const CHAPTERS = [
  {
    id: 0,
    tag: "01 · TEAR",
    pillar: "PILLAR 1 · v0.2.0",
    title: "The Leaf & The Tear (Single-Pass Entry)",
    caption:
      "Every login is a single-use leaf. Once torn, a stolen or phished token is dead on arrival.",
  },
  {
    id: 1,
    tag: "02 · 365d OFFLINE",
    pillar: "PILLAR 2 · v0.3.0",
    title: "365-Day Offline Quantum-Safe Tree",
    caption:
      "No elliptic curves for quantum computers to break. Devices survive 365 days offline.",
  },
  {
    id: 2,
    tag: "03 · KLEIN TRAP",
    pillar: "PILLAR 3 · v0.3.5",
    title: "The Klein Bottle Geometry (AI Bot Trap)",
    caption:
      "No 403 walls for AI bots to learn from. Bots burn their own memory inside a stateless labyrinth.",
  },
  {
    id: 3,
    tag: "04 · 2-TIER OAUTH",
    pillar: "PILLAR 4 · v0.4.0",
    title: "Drop-In OAuth Sidecar (Fast 2-Tier Flow)",
    caption:
      "Plugs into Okta, Keycloak, and Spring Boot today. Replaces refresh tokens without slowing everyday APIs.",
  },
  {
    id: 4,
    tag: "05 · SURGICAL DECOY",
    pillar: "PILLAR 5 · v0.5.0",
    title: "Surgical Leaf Decoy (Zero-Outage Revocation)",
    caption:
      "Leaves only know their own address and arrive pre-expired. Decoy one compromised leaf—never lock out healthy sessions.",
  },
];

const CHAPTER_DURATION_MS = 5500;

export function TornNoteStoryPlayer() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [chapter, setChapter] = useState(0);
  const [playing, setPlaying] = useState(true);
  const [progressPct, setProgressPct] = useState(0);

  const stateRef = useRef({
    chapter: 0,
    playing: true,
    elapsedMs: 0,
    lastTs: 0,
  });

  useEffect(() => {
    stateRef.current.playing = playing;
  }, [playing]);

  function selectChapter(idx: number) {
    stateRef.current.chapter = idx;
    stateRef.current.elapsedMs = 0;
    setChapter(idx);
    setProgressPct(0);
  }

  useEffect(() => {
    let raf = 0;

    function drawLeaf(
      ctx: CanvasRenderingContext2D,
      x: number,
      y: number,
      r: number,
      color: string,
      tornSplit = 0
    ) {
      ctx.save();
      ctx.translate(x, y);
      if (tornSplit <= 0.01) {
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.moveTo(0, -r);
        ctx.quadraticCurveTo(r * 0.95, -r * 0.1, 0, r);
        ctx.quadraticCurveTo(-r * 0.95, -r * 0.1, 0, -r);
        ctx.fill();
      } else {
        // Two separating torn halves
        const sep = tornSplit * 11;
        ctx.save();
        ctx.translate(-sep * 0.45, -sep * 0.18);
        ctx.rotate(-tornSplit * 0.45);
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.moveTo(0, -r);
        ctx.lineTo(-1, r);
        ctx.quadraticCurveTo(-r * 0.95, -r * 0.1, 0, -r);
        ctx.fill();
        ctx.restore();

        ctx.save();
        ctx.translate(sep * 0.45, sep * 0.18);
        ctx.rotate(tornSplit * 0.45);
        ctx.fillStyle = "rgba(155, 241, 212, 0.55)";
        ctx.beginPath();
        ctx.moveTo(0, -r);
        ctx.quadraticCurveTo(r * 0.95, -r * 0.1, 0, r);
        ctx.lineTo(1, -r);
        ctx.fill();
        ctx.restore();
      }
      ctx.restore();
    }

    function drawTree(
      ctx: CanvasRenderingContext2D,
      cx: number,
      baseY: number,
      tNorm: number,
      activeChap: number
    ) {
      // Glowing trunk & branches inside Device bezel
      ctx.strokeStyle = "#3f8d7b";
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.moveTo(cx, baseY);
      ctx.lineTo(cx, baseY - 58);
      ctx.stroke();

      const tips: [number, number][] = [
        [cx - 46, baseY - 76],
        [cx - 26, baseY - 98],
        [cx - 8, baseY - 108],
        [cx + 12, baseY - 104],
        [cx + 32, baseY - 92],
        [cx + 48, baseY - 72],
        [cx - 34, baseY - 58],
        [cx - 12, baseY - 74],
        [cx + 16, baseY - 72],
        [cx + 38, baseY - 54],
      ];

      ctx.lineWidth = 1.6;
      for (const [tx, ty] of tips) {
        ctx.strokeStyle = "rgba(134, 242, 209, 0.34)";
        ctx.beginPath();
        ctx.moveTo(cx, baseY - 46);
        ctx.quadraticCurveTo((cx + tx) * 0.5, baseY - 62, tx, ty);
        ctx.stroke();
      }

      // Draw 10 leaves L1..L10
      tips.forEach(([tx, ty], i) => {
        const isCompromisedL3 = activeChap === 4 && i === 2;
        const pulse = 0.8 + 0.2 * Math.sin(tNorm * Math.PI * 4 + i);
        const col = isCompromisedL3
          ? "#ff6b7d"
          : `rgba(134, 242, 209, ${0.72 * pulse + 0.28})`;
        const size = activeChap === 1 ? 5.5 + 1.5 * Math.sin(tNorm * 8 + i) : 6.2;
        drawLeaf(ctx, tx, ty, size, col, 0);
        if (isCompromisedL3) {
          ctx.strokeStyle = "#ff9fb0";
          ctx.lineWidth = 1.4;
          ctx.beginPath();
          ctx.arc(tx, ty, 11 + 2 * Math.sin(tNorm * 10), 0, Math.PI * 2);
          ctx.stroke();
        }
      });
    }

    function kleinXY(
      u: number,
      v: number,
      cx: number,
      cy: number,
      rot: number,
      scale: number
    ): [number, number] {
      const ch = Math.cos(u * 0.5);
      const sh = Math.sin(u * 0.5);
      const sv = Math.sin(v);
      const s2v = Math.sin(2 * v);
      const fac = 1.9 + ch * sv - sh * s2v;
      const x = fac * Math.cos(u);
      const y = fac * Math.sin(u);
      const z = sh * sv + ch * s2v;
      const x1 = x * Math.cos(rot) - y * Math.sin(rot);
      const y1 = x * Math.sin(rot) + y * Math.cos(rot);
      const tilt = 0.56;
      const y2 = y1 * Math.cos(tilt) - z * Math.sin(tilt);
      return [cx + x1 * scale, cy + y2 * scale];
    }

    function render(now: number) {
      const s = stateRef.current;
      if (s.lastTs === 0) s.lastTs = now;
      const dt = Math.min(80, now - s.lastTs);
      s.lastTs = now;

      if (s.playing) {
        s.elapsedMs += dt;
        if (s.elapsedMs >= CHAPTER_DURATION_MS) {
          s.elapsedMs = 0;
          s.chapter = (s.chapter + 1) % CHAPTERS.length;
          setChapter(s.chapter);
        }
        setProgressPct(Math.round((s.elapsedMs / CHAPTER_DURATION_MS) * 100));
      }

      const canvas = canvasRef.current;
      if (canvas) {
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        const rect = canvas.getBoundingClientRect();
        const tw = Math.max(360, Math.floor(rect.width * dpr));
        const th = Math.max(220, Math.floor(rect.height * dpr));
        if (canvas.width !== tw || canvas.height !== th) {
          canvas.width = tw;
          canvas.height = th;
        }
        const ctx = canvas.getContext("2d");
        if (ctx) {
          ctx.save();
          ctx.scale(dpr, dpr);
          const w = rect.width;
          const h = rect.height;
          const t = s.elapsedMs / CHAPTER_DURATION_MS;

          ctx.fillStyle = "#060d14";
          ctx.fillRect(0, 0, w, h);

          // Left Device Container
          const devX = 24;
          const devW = Math.min(200, w * 0.27);
          const devY = 24;
          const devH = h - 48;
          ctx.fillStyle = "rgba(13, 24, 34, 0.92)";
          ctx.strokeStyle = "rgba(134, 242, 209, 0.25)";
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          ctx.roundRect(devX, devY, devW, devH, 14);
          ctx.fill();
          ctx.stroke();

          ctx.font = "700 10px ui-monospace, monospace";
          ctx.fillStyle = "#9bf1d4";
          ctx.fillText("USER DEVICE · TREE", devX + 12, devY + 20);

          drawTree(ctx, devX + devW * 0.5, devY + devH - 22, t, s.chapter);

          const midStartX = devX + devW + 12;
          const rightCx = Math.max(w * 0.72, w - 165);
          const rightCy = h * 0.5;

          if (s.chapter === 0) {
            // Scene 1: Single leaf flies and tears in half at server verifier
            const gateX = w - 175;
            ctx.fillStyle = "rgba(12, 22, 33, 0.94)";
            ctx.strokeStyle = "rgba(134, 242, 209, 0.35)";
            ctx.beginPath();
            ctx.roundRect(gateX, 34, 150, h - 68, 14);
            ctx.fill();
            ctx.stroke();
            ctx.fillStyle = "#9bf1d4";
            ctx.fillText("VERIFIER GATE", gateX + 16, 56);
            ctx.fillStyle = "#8ba19c";
            ctx.fillText("Channel TLS Bound", gateX + 16, 74);

            // Connection line
            ctx.strokeStyle = "rgba(134, 242, 209, 0.22)";
            ctx.setLineDash([5, 5]);
            ctx.beginPath();
            ctx.moveTo(midStartX, h * 0.45);
            ctx.lineTo(gateX - 10, h * 0.45);
            ctx.stroke();
            ctx.setLineDash([]);

            const flyP = Math.min(1, t * 1.45);
            const lx = midStartX + (gateX + 45 - midStartX) * flyP;
            const tearAmt = t > 0.5 ? Math.min(1, (t - 0.5) * 3) : 0;
            drawLeaf(ctx, lx, h * 0.45, 11, "#86f2d1", tearAmt);

            if (t > 0.62) {
              ctx.fillStyle = "#9bf1d4";
              ctx.fillText("TORN -> DEAD ON REPLAY", gateX + 12, h * 0.45 + 38);
            }
          } else if (s.chapter === 1) {
            // Scene 2: 365-Day Offline Quantum-Safe Tree
            const cloudX = w - 180;
            ctx.fillStyle = "rgba(255, 107, 125, 0.08)";
            ctx.strokeStyle = "rgba(255, 107, 125, 0.4)";
            ctx.setLineDash([4, 4]);
            ctx.beginPath();
            ctx.roundRect(cloudX, 46, 152, h - 92, 14);
            ctx.fill();
            ctx.stroke();
            ctx.setLineDash([]);
            ctx.fillStyle = "#ff9fb0";
            ctx.fillText("CLOUD DISCONNECTED", cloudX + 14, 72);
            ctx.fillText("0 Handshakes Needed", cloudX + 14, 90);

            // Disconnected cut in middle
            const cutX = (midStartX + cloudX) * 0.5;
            ctx.strokeStyle = "#ff6b7d";
            ctx.lineWidth = 2;
            ctx.beginPath();
            ctx.moveTo(cutX - 8, h * 0.5 - 8);
            ctx.lineTo(cutX + 8, h * 0.5 + 8);
            ctx.moveTo(cutX + 8, h * 0.5 - 8);
            ctx.lineTo(cutX - 8, h * 0.5 + 8);
            ctx.stroke();

            const day = Math.min(365, Math.max(1, Math.round(t * 365)));
            ctx.fillStyle = "#9bf1d4";
            ctx.font = "700 13px ui-monospace, monospace";
            ctx.fillText(`EPOCH ${day} / 365`, midStartX + 6, h * 0.42);
            ctx.font = "500 11px ui-monospace, monospace";
            ctx.fillStyle = "#cfe0dc";
            ctx.fillText("Plonky3 Hash Math · 124 KB RAM", midStartX + 6, h * 0.54);
          } else if (s.chapter === 2) {
            // Scene 3: Klein Bottle Geometry (AI Bot Trap)
            const rot = now * 0.0008;
            const scale = Math.min(48, h * 0.16);
            for (let iu = 0; iu < 28; iu++) {
              const u = (iu / 28) * Math.PI * 2;
              ctx.beginPath();
              for (let iv = 0; iv <= 12; iv++) {
                const v = (iv / 12) * Math.PI * 2;
                const [px, py] = kleinXY(u, v, rightCx, rightCy, rot, scale);
                if (iv === 0) ctx.moveTo(px, py);
                else ctx.lineTo(px, py);
              }
              ctx.strokeStyle = Math.abs(u - Math.PI) < 0.3 ? "rgba(255,107,125,0.45)" : "rgba(134,242,209,0.2)";
              ctx.lineWidth = 1;
              ctx.stroke();
            }
            // Real emerald particle exits smoothly
            const [rx, ry] = kleinXY((t * 3.5) % (Math.PI * 1.3), 0.5, rightCx, rightCy, rot, scale);
            ctx.fillStyle = "#86f2d1";
            ctx.beginPath();
            ctx.arc(rx, ry, 4.5, 0, Math.PI * 2);
            ctx.fill();

            // Red bot swarm loops endlessly on -1 manifold
            for (let b = 0; b < 8; b++) {
              const u = ((t * 5 + b * 0.78) % (Math.PI * 2));
              const [bx, by] = kleinXY(u, Math.PI + u * 0.5, rightCx, rightCy, rot, scale);
              ctx.fillStyle = "#ff6b7d";
              ctx.beginPath();
              ctx.arc(bx, by, 4.2, 0, Math.PI * 2);
              ctx.fill();
            }

            const botKb = Math.round(4 + t * 83);
            ctx.fillStyle = "#ff9fb0";
            ctx.fillText(`BOT MEMORY: ${botKb} KB`, midStartX, h * 0.36);
            ctx.fillStyle = "#9bf1d4";
            ctx.fillText(`SERVER RAM: 296 B (FLAT)`, midStartX, h * 0.50);
          } else if (s.chapter === 3) {
            // Scene 4: Drop-in OAuth Sidecar (Fast 2-Tier Flow)
            const sideX = (midStartX + w - 160) * 0.5 - 10;
            const rpX = w - 165;

            ctx.fillStyle = "rgba(15, 34, 41, 0.94)";
            ctx.strokeStyle = "rgba(134, 242, 209, 0.45)";
            ctx.beginPath();
            ctx.roundRect(sideX, 40, 128, h - 80, 12);
            ctx.fill();
            ctx.stroke();
            ctx.fillStyle = "#9bf1d4";
            ctx.fillText("v0.4 SIDECAR", sideX + 16, 66);
            ctx.fillStyle = "#9fb5b0";
            ctx.fillText("RFC 8693", sideX + 16, 84);

            ctx.fillStyle = "rgba(14, 24, 36, 0.94)";
            ctx.strokeStyle = "rgba(122, 185, 224, 0.35)";
            ctx.beginPath();
            ctx.roundRect(rpX, 40, 140, h - 80, 12);
            ctx.fill();
            ctx.stroke();
            ctx.fillStyle = "#9ccdf4";
            ctx.fillText("SPRING / OKTA / KC", rpX + 12, 66);
            ctx.fillStyle = "#9fb5b0";
            ctx.fillText("99% Normal APIs", rpX + 12, 84);

            // 1 slow leaf to Sidecar
            const lx = midStartX + ((t * 1.4) % 1) * (sideX - midStartX);
            drawLeaf(ctx, lx, h * 0.54, 7, "#86f2d1", 0);

            // Fast compact 271 B Bearer tokens zipping to RP
            for (let k = 0; k < 3; k++) {
              const p = (t * 3 + k * 0.33) % 1;
              const bx = sideX + 132 + p * (rpX - (sideX + 136));
              ctx.fillStyle = "#86f2d1";
              ctx.beginPath();
              ctx.roundRect(bx, h * 0.5 - 9, 28, 18, 5);
              ctx.fill();
              ctx.fillStyle = "#06130f";
              ctx.font = "700 8px ui-monospace, monospace";
              ctx.fillText("271B", bx + 4, h * 0.5 + 3);
            }
            ctx.font = "700 10px ui-monospace, monospace";
          } else {
            // Scene 5: Surgical Leaf Decoy (Zero-Outage Revocation)
            const gateX = w - 180;
            ctx.fillStyle = "rgba(12, 22, 33, 0.94)";
            ctx.strokeStyle = "rgba(134, 242, 209, 0.35)";
            ctx.beginPath();
            ctx.roundRect(gateX, 34, 155, h - 68, 14);
            ctx.fill();
            ctx.stroke();
            ctx.fillStyle = "#9bf1d4";
            ctx.fillText("9/9 HEALTHY: 200 OK", gateX + 14, 62);
            ctx.fillStyle = "#ff8d9c";
            ctx.fillText("L3 DECOYED -> σ = -1", gateX + 14, h - 48);

            // Healthy leaf stream across top
            const hx = midStartX + ((t * 2) % 1) * (gateX - midStartX);
            drawLeaf(ctx, hx, h * 0.34, 7.5, "#86f2d1", 0);

            // Single compromised L3 leaf shunted to bottom shadow trap
            const sx = midStartX + ((t * 1.6) % 1) * (gateX - midStartX);
            const sy = h * 0.55 + ((t * 1.6) % 1) * (h * 0.22);
            drawLeaf(ctx, sx, sy, 7.5, "#ff6b7d", 0);

            ctx.fillStyle = "#9fb5b0";
            ctx.fillText("Windowed Decoy · 0 DB writes on L3", midStartX, h * 0.48);
          }

          ctx.restore();
        }
      }

      raf = requestAnimationFrame(render);
    }

    raf = requestAnimationFrame(render);
    return () => cancelAnimationFrame(raf);
  }, []);

  const active = CHAPTERS[chapter] ?? CHAPTERS[0];

  return (
    <section className="story-protocol-suite" id="story-player" style={{ paddingTop: 42, paddingBottom: 42 }}>
      <div className="story-container">
        <div className="protocol-box" style={{ padding: "22px 24px" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12, marginBottom: 14 }}>
            <div>
              <div className="story-eyebrow">
                <Sparkles size={12} style={{ display: "inline", verticalAlign: "-2px", marginRight: 5 }} />
                {active.pillar} · 30-SECOND ANIMATED PROTOCOL WALKTHROUGH
              </div>
              <h2 style={{ margin: "4px 0 0", color: "#ebf5f1", fontSize: 22, letterSpacing: "-0.02em" }}>
                {active.title}
              </h2>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <button
                type="button"
                className="proof-tab-btn active"
                onClick={() => setPlaying((p) => !p)}
              >
                {playing ? <Pause size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 4 }} /> : <Play size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 4 }} />}
                {playing ? "Pause" : "Play"}
              </button>
              <button
                type="button"
                className="proof-tab-btn"
                onClick={() => {
                  selectChapter(0);
                  setPlaying(true);
                }}
              >
                <RotateCcw size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 4 }} />
                Restart
              </button>
            </div>
          </div>

          <canvas
            ref={canvasRef}
            style={{ width: "100%", height: 245, display: "block", borderRadius: 14, border: "1px solid rgba(155, 241, 212, 0.2)" }}
            aria-label="5-Chapter Animated Torn Note Tree, Klein Bottle Geometry, and Surgical Leaf Decoy Explainer"
          />

          <div style={{ marginTop: 12, padding: "10px 14px", borderRadius: 10, background: "#070d13", border: "1px solid rgba(134, 242, 209, 0.2)", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
            <strong style={{ color: "#eaf7f3", fontSize: 13.5 }}>{active.caption}</strong>
            <span style={{ fontSize: 11, color: "#9bf1d4", fontFamily: "ui-monospace, monospace" }}>
              Scene {chapter + 1} / {CHAPTERS.length}
            </span>
          </div>

          <div className="bar-track" style={{ height: 4, marginTop: 10 }}>
            <div className="bar-fill" style={{ width: `${progressPct}%`, transition: "width 0.1s linear" }} />
          </div>

          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 12 }}>
            {CHAPTERS.map((c) => (
              <button
                key={c.id}
                type="button"
                className={chapter === c.id ? "proof-tab-btn active" : "proof-tab-btn"}
                style={{ fontSize: 11 }}
                onClick={() => selectChapter(c.id)}
              >
                {c.tag}
              </button>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
