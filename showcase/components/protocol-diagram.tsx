"use client";

import { useEffect, useState } from "react";
import { Pause, Play, RotateCcw, SkipBack, SkipForward } from "lucide-react";

type FlowId = "chain" | "custody" | "zk";

type FlowStep = {
  title: string;
  caption: string;
  equation: string;
  activeNodes: number[];
  activeEdge: number;
};

type FlowDef = {
  id: FlowId;
  tab: string;
  subtitle: string;
  nodes: { label: string; sub: string; x: number; y: number }[];
  edges: { from: number; to: number; label: string }[];
  steps: FlowStep[];
};

const flows: FlowDef[] = [
  {
    id: "chain",
    tab: "1 · Witnessed Chain of Trust",
    subtitle: "Tier 0 Root HSM -> Quota-Bounded Issuance -> RFC 9943 Policy -> 2k > n + f Witnesses -> RFC 9942 COSE Receipt",
    nodes: [
      { label: "Tier 0 Root HSM", sub: "Offline Anchor", x: 95, y: 110 },
      { label: "Tier 1 Delegate", sub: "Quota-Bounded", x: 280, y: 110 },
      { label: "TrustLog Writer", sub: "RFC 9943 + 0x00/01", x: 470, y: 110 },
      { label: "Witness Quorum", sub: "2k > n + f (3 of 4)", x: 660, y: 55 },
      { label: "RFC 9942 Receipt", sub: "vds=395 / vdp=396", x: 825, y: 145 },
    ],
    edges: [
      { from: 0, to: 1, label: "DelegationCert" },
      { from: 1, to: 2, label: "BatchManifest (R, seq, N)" },
      { from: 2, to: 3, label: "Checkpoint + Consistency" },
      { from: 3, to: 4, label: "COSE_Sign1 + Cosigs" },
    ],
    steps: [
      {
        title: "Root Anchor Signs Bounded Delegation",
        caption: "Offline Tier 0 HSM signs DelegationCert specifying max_note_count, max_batches, scope, and revocation_epoch.",
        equation: "DelegationVc = COSE_Sign1(sk_root, did:key, {max_notes, max_batches, epoch})",
        activeNodes: [0, 1],
        activeEdge: 0,
      },
      {
        title: "Delegate Submits BatchManifest Under RFC 9943",
        caption: "Regional issuer commits N notes into an EMPTY_LEAF-padded SHA-256 Merkle root R and submits BatchManifest.",
        equation: "Policy check: active_cert && note_count <= max_note_count && batch_seq < max_batches",
        activeNodes: [1, 2],
        activeEdge: 1,
      },
      {
        title: "Byzantine Witnesses Verify Append-Only Consistency",
        caption: "n=4 witnesses check Ed25519 log signature and RFC 6962 SUBPROOF consistency, requiring k=3 co-signatures (2*3 > 4 + 1).",
        equation: "Quorum invariant: 2k > n + f  ==>  any two k-quorums overlap in >= 1 honest witness",
        activeNodes: [2, 3],
        activeEdge: 2,
      },
      {
        title: "RFC 9942 COSE Receipt Embedded for Offline Audit",
        caption: "Log emits tagged COSE_Sign1 (alg=-8, vds=1, vdp=inclusion+witnesses) cached directly inside VCDM 2.0 evidence.",
        equation: "Receipt = COSE_Sign1_tag18({alg: -8, kid: origin, vds: 395->1}, {vdp: 396->VDP})",
        activeNodes: [3, 4],
        activeEdge: 3,
      },
    ],
  },
  {
    id: "custody",
    tab: "2 · 3-of-3 Split Custody",
    subtitle: "Independent Canonical Transaction Verification Across Separated Devices — Zero Utility on Partial Breach",
    nodes: [
      { label: "Canonical Tx V1", sub: "BE32 Length-Prefixed", x: 95, y: 110 },
      { label: "Host A: Master", sub: "WebAuthn / HSM", x: 325, y: 45 },
      { label: "Device B: Half A_i", sub: "Single-Use Leaf", x: 325, y: 120 },
      { label: "Device C: Half B_i", sub: "Hardware Enclave", x: 325, y: 195 },
      { label: "Verifier Gate", sub: "3-of-3 + Merkle Check", x: 750, y: 110 },
    ],
    edges: [
      { from: 0, to: 1, label: "H_tx + challenge" },
      { from: 0, to: 2, label: "D_note == D_tx" },
      { from: 0, to: 3, label: "D_bound" },
      { from: 2, to: 4, label: "sigs(M, A_i, B_i)" },
    ],
    steps: [
      {
        title: "Canonical Snapshot Prevents Serialization Ambiguity",
        caption: "Verifier constructs injective big-endian length-prefixed TransactionEnvelopeV1 so tampered fields always mutate D_tx.",
        equation: "encodeTuple(x_1..x_m) = BE32(|x_1|)||x_1 || ... || BE32(|x_m|)||x_m  (injective!)",
        activeNodes: [0],
        activeEdge: 0,
      },
      {
        title: "Master & Separated Hosts Verify Without Blind Signing",
        caption: "Host A (master), Host B (A_i), and Enclave C (B_i) each independently recompute D_bound from visible tx fields.",
        equation: "D_bound = SHA-256(\"TORN-NOTE/bound-authorization/v1\\0\" || encodeTuple(R, id, pkA, pkB, D_note))",
        activeNodes: [0, 1, 2, 3],
        activeEdge: 1,
      },
      {
        title: "Additive Key-Homomorphism & Inventory Binding",
        caption: "Threshold-homomorphic scaffolding guarantees partial subsets have zero utility while Leaf L_i binds (id, pkA, pkB) in R.",
        equation: "s = x + z_A + z_B ==> sG = X + Z_A + Z_B   |   L_i = SHA-256(0x00 || encodeTuple(id, pkA, pkB))",
        activeNodes: [1, 2, 3, 4],
        activeEdge: 3,
      },
      {
        title: "Stateless Verifier Confirms Strict Merkle Bounds",
        caption: "Before consuming anything, verifier checks N >= 1, 0 <= idx < N, |pi| = expectedDepth(N), (idx >>> |pi|) == 0, and 3-of-3 sigs.",
        equation: "Subset compromise (< 3 factors) => Rej  |  Out-of-inventory (pkA', pkB') => Rej",
        activeNodes: [4],
        activeEdge: 3,
      },
    ],
  },
  {
    id: "zk",
    tab: "3 · Curve-Free STARK & Shards",
    subtitle: "Goldilocks Poseidon2 FRI-STARK (0 Curves) -> u32_be(eta[0..4]) % M Sharding -> ShardWal & Tripwire Kill Switch -> SpendBatchAnchor",
    nodes: [
      { label: "STARK Prover", sub: "Goldilocks p=2^64-2^32+1", x: 100, y: 110 },
      { label: "OpenID4VP Gate", sub: "FRI + HybridPq Gate", x: 315, y: 110 },
      { label: "Shard Router", sub: "u32_be(eta[0..4]) % M", x: 525, y: 110 },
      { label: "Shard k + WAL", sub: "TNWL + Tripwire Guard", x: 715, y: 55 },
      { label: "SpendBatchAnchor", sub: "Epoch Root -> TrustLog", x: 765, y: 185 },
    ],
    edges: [
      { from: 0, to: 1, label: "FRI Proof + (R, batch_id, eta, D_tx)" },
      { from: 1, to: 2, label: "route(eta)" },
      { from: 2, to: 3, label: "INSERT + SHA-256 WAL" },
      { from: 3, to: 4, label: "tlog_root(etas)" },
    ],
    steps: [
      {
        title: "Zero-Curve Key Derivation & Canonical Limbs",
        caption: "Curve-free Poseidon2 over Goldilocks (0 elliptic curves) derives K_N and eta with strict < p limb checks and non-tripwire status.",
        equation: "0 <= limb_j < 2^64 - 2^32 + 1  &&  is_tripwire === 0  &&  eta = Poseidon2(K_N, noteId, batch_id)",
        activeNodes: [0, 1],
        activeEdge: 0,
      },
      {
        title: "16-Query SHA-256 FRI Verification + HybridPq",
        caption: "OpenID4VP gate verifies the transparent STARK (0.522 ms avg) plus Ed25519 + SLH-DSA-SHA2-FORS witness/VC signatures without trusted setup.",
        equation: "verify_spend(stark_proof, [root, batch_id, eta, txDigest]) == Ok(())",
        activeNodes: [1, 2],
        activeEdge: 1,
      },
      {
        title: "Persistent Shard Commit & Tripwire Kill Switch",
        caption: "Shard k persists SpendReceipt to SHA-256 ShardWal (409 on conflict). Any tripwire decoy poke atomically sets BATCH_REVOKED across all shards.",
        equation: "shard_id = u32_be(eta[0..4]) % M   |   tripwire_hit -> BATCH_REVOKED(batch_id)",
        activeNodes: [2, 3],
        activeEdge: 2,
      },
      {
        title: "Periodic Audit Anchoring Back to TrustLog",
        caption: "Each shard hashes new epoch nullifiers into LogCRHF Merkle root nullifier_root and logs HybridPq-signed SpendBatchAnchor under witness quorum.",
        equation: "SpendBatchAnchor(reg, shard_id, epoch, count, tlog_root(etas)) -> TrustLog",
        activeNodes: [3, 4],
        activeEdge: 3,
      },
    ],
  },
];

export function ProtocolDiagram() {
  const [flowId, setFlowId] = useState<FlowId>("chain");
  const [stepIdx, setStepIdx] = useState(0);
  const [playing, setPlaying] = useState(true);

  const flow = flows.find((f) => f.id === flowId) ?? flows[0];
  const step = flow.steps[stepIdx % flow.steps.length];

  useEffect(() => {
    if (!playing) return;
    const id = setInterval(() => {
      setStepIdx((prev) => (prev + 1) % flow.steps.length);
    }, 3200);
    return () => clearInterval(id);
  }, [playing, flow.steps.length]);

  function selectFlow(id: FlowId) {
    setFlowId(id);
    setStepIdx(0);
  }

  return (
    <div className="protocol-box" id="protocol">
      <div className="protocol-top-bar">
        <div className="sim-tabs" style={{ marginBottom: 0 }}>
          {flows.map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => selectFlow(f.id)}
              className={flowId === f.id ? "sim-tab active" : "sim-tab"}
            >
              {f.tab}
            </button>
          ))}
        </div>

        <div className="protocol-controls">
          <button
            type="button"
            className="sim-btn secondary"
            onClick={() => {
              setPlaying(false);
              setStepIdx((p) => (p - 1 + flow.steps.length) % flow.steps.length);
            }}
            aria-label="Previous step"
          >
            <SkipBack size={13} />
          </button>
          <button
            type="button"
            className="sim-btn"
            onClick={() => setPlaying((p) => !p)}
          >
            {playing ? <Pause size={13} /> : <Play size={13} />}
            {playing ? "Pause" : "Play"}
          </button>
          <button
            type="button"
            className="sim-btn secondary"
            onClick={() => {
              setPlaying(false);
              setStepIdx((p) => (p + 1) % flow.steps.length);
            }}
            aria-label="Next step"
          >
            <SkipForward size={13} />
          </button>
          <button
            type="button"
            className="sim-btn secondary"
            onClick={() => {
              setPlaying(false);
              setStepIdx(0);
            }}
            aria-label="Reset diagram"
          >
            <RotateCcw size={13} />
          </button>
        </div>
      </div>

      <p className="protocol-sub">{flow.subtitle}</p>

      <div className="protocol-svg-wrap">
        <svg viewBox="0 0 920 245" className="protocol-svg" role="img" aria-label={flow.tab}>
          <defs>
            <marker id="tn-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
              <path d="M0,0 L8,4 L0,8 Z" fill="#86f2d1" />
            </marker>
            <marker id="tn-arrow-dim" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
              <path d="M0,0 L8,4 L0,8 Z" fill="#3a5260" />
            </marker>
            <filter id="tn-glow" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="4" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          {flow.edges.map((e, i) => {
            const a = flow.nodes[e.from];
            const b = flow.nodes[e.to];
            const isActive = i === step.activeEdge;
            const mx = (a.x + b.x) / 2;
            const my = (a.y + b.y) / 2 - 11;
            const pathD = `M ${a.x + 68} ${a.y} L ${b.x - 68} ${b.y}`;
            return (
              <g key={`${flow.id}-e-${i}`}>
                <line
                  x1={a.x + 66}
                  y1={a.y}
                  x2={b.x - 66}
                  y2={b.y}
                  stroke={isActive ? "#86f2d1" : "#2d434f"}
                  strokeWidth={isActive ? 2.4 : 1.4}
                  strokeDasharray={isActive ? "none" : "4 4"}
                  markerEnd={isActive ? "url(#tn-arrow)" : "url(#tn-arrow-dim)"}
                />
                {isActive && (
                  <circle r="5" fill="#9bf1d4" filter="url(#tn-glow)">
                    <animateMotion dur="1.4s" repeatCount="indefinite" path={pathD} />
                  </circle>
                )}
                <rect
                  x={mx - 62}
                  y={my - 11}
                  width="124"
                  height="18"
                  rx="6"
                  fill="#0a131c"
                  stroke={isActive ? "rgba(155,241,212,.45)" : "rgba(178,214,207,.12)"}
                />
                <text
                  x={mx}
                  y={my + 1}
                  textAnchor="middle"
                  fill={isActive ? "#c8f8e8" : "#7e9896"}
                  fontSize="9"
                  fontFamily="ui-monospace, monospace"
                >
                  {e.label}
                </text>
              </g>
            );
          })}

          {flow.nodes.map((n, idx) => {
            const active = step.activeNodes.includes(idx);
            return (
              <g key={`${flow.id}-n-${idx}`} transform={`translate(${n.x}, ${n.y})`}>
                <rect
                  x="-66"
                  y="-28"
                  width="132"
                  height="56"
                  rx="13"
                  fill={active ? "rgba(25, 62, 58, 0.9)" : "#101a24"}
                  stroke={active ? "#86f2d1" : "rgba(167, 206, 200, 0.22)"}
                  strokeWidth={active ? 2 : 1.2}
                />
                <text
                  x="0"
                  y="-4"
                  textAnchor="middle"
                  fill={active ? "#ecfff9" : "#cde0db"}
                  fontSize="11.5"
                  fontWeight="700"
                  fontFamily="Inter, ui-sans-serif, sans-serif"
                >
                  {n.label}
                </text>
                <text
                  x="0"
                  y="14"
                  textAnchor="middle"
                  fill={active ? "#9bf1d4" : "#809896"}
                  fontSize="9"
                  fontFamily="ui-monospace, monospace"
                >
                  {n.sub}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="protocol-readout">
        <div className="protocol-step-pills">
          {flow.steps.map((s, i) => (
            <button
              key={s.title}
              type="button"
              onClick={() => {
                setPlaying(false);
                setStepIdx(i);
              }}
              className={stepIdx === i ? "protocol-step-pill active" : "protocol-step-pill"}
            >
              <span>0{i + 1}</span>
              {s.title}
            </button>
          ))}
        </div>
        <div className="protocol-detail-card">
          <div className="sim-cmd-bar" style={{ marginBottom: 8 }}>{step.equation}</div>
          <p>{step.caption}</p>
        </div>
      </div>
    </div>
  );
}
