"use client";

import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Cpu, FileJson, RefreshCw, ShieldAlert, ShieldCheck, Users } from "lucide-react";
import artifacts from "@/lib/artifacts.json";

type SandboxId = "breach" | "quorum" | "shards" | "vcdm";

async function sha256Hex(text: string): Promise<string> {
  if (typeof window === "undefined" || !window.crypto?.subtle) {
    let h = 2166136261;
    for (let i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16).padStart(8, "0").repeat(8);
  }
  const buf = new TextEncoder().encode(text);
  const digest = await window.crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

type ShardEntry = {
  etaHex: string;
  txDigestHex: string;
  shardId: number;
  commitCount: number;
  anchoredEpoch?: number;
};

export function InteractiveSandboxes() {
  const [sandbox, setSandbox] = useState<SandboxId>("breach");

  // Demo 1: Endpoint Breach & Zero-Utility Simulator
  const [compMaster, setCompMaster] = useState(true);
  const [compHalfA, setCompHalfA] = useState(false);
  const [compHalfB, setCompHalfB] = useState(false);
  const [recipient, setRecipient] = useState("US89-SUPPLIER-4821");
  const [amount, setAmount] = useState("850000");
  const [postSpendScrape, setPostSpendScrape] = useState(false);
  const [breachConsumed, setBreachConsumed] = useState(false);
  const [breachDigest, setBreachDigest] = useState(artifacts.goldenVector.core.txDigestHex);
  const [breachVerdict, setBreachVerdict] = useState<{ ok: boolean; code: string; msg: string; theorem: string }>({
    ok: false,
    code: "IDLE",
    msg: "Toggle compromised hosts or tamper fields, then click Evaluate Authorization.",
    theorem: "Authorization.strict_subset_insufficiency",
  });

  useEffect(() => {
    const canon = JSON.stringify({
      root: artifacts.goldenVector.core.rootHex,
      noteId: "golden-note-2",
      recipient,
      amountMinor: Number(amount) || 0,
      currency: "INR",
    });
    sha256Hex(canon).then(setBreachDigest);
  }, [recipient, amount]);

  function evaluateBreach() {
    const tamperedTx = recipient !== "US89-SUPPLIER-4821" || amount !== "850000";
    if (postSpendScrape && !breachConsumed) {
      setBreachConsumed(true);
    }
    if (breachConsumed || postSpendScrape) {
      setBreachVerdict({
        ok: false,
        code: "409 DoubleSpendConflict",
        msg: "Nullifier eta already reached terminal state CONSUMED (commitCount = 1). Scraping (skA_i, skB_i) after spend yields zero utility.",
        theorem: "SpendStateMachine.reachable_store_invariant & terminal_state_immutable",
      });
      return;
    }
    const attackerKeysOnly = [compMaster, compHalfA, compHalfB].filter(Boolean).length;
    if (attackerKeysOnly > 0 && attackerKeysOnly < 3) {
      setBreachVerdict({
        ok: false,
        code: "InvalidInnerProof (Subset Insufficient)",
        msg: `Attacker captured ${attackerKeysOnly}/3 separated factors (${[
          compMaster && "master",
          compHalfA && "Half A_i",
          compHalfB && "Half B_i",
        ]
          .filter(Boolean)
          .join(" + ")}). Missing co-custody factors fail Ed25519 verification; inventing rogue (A', B') fails Merkle root inclusion.`,
        theorem: "Authorization.strict_subset_insufficiency & no_out_of_inventory_fabrication",
      });
      return;
    }
    if (tamperedTx) {
      setBreachVerdict({
        ok: false,
        code: "TransactionMismatch (Invalid Bound Digest)",
        msg: `Digest ${breachDigest.slice(0, 18)}... diverges from the canonical US89-SUPPLIER-4821 / 850000 snapshot signed by separated devices.`,
        theorem: "Authorization.exact_action_binding_legacy & v1_prevents_note_splicing",
      });
      return;
    }
    setBreachConsumed(true);
    setBreachVerdict({
      ok: true,
      code: "200 OK · SpendReceipt Issued (commitCount = 1)",
      msg: `All 3-of-3 factors verified canonical digest ${breachDigest.slice(0, 18)}... over Merkle root ${artifacts.goldenVector.core.rootHex.slice(0, 14)}.... Single-use note consumed!`,
      theorem: "Authorization.verifyCore_complete & SpendStateMachine.reachable_store_invariant",
    });
  }

  // Demo 2: Byzantine Witness Quorum (2k > n + f)
  const [quorumMode, setQuorumMode] = useState<"unsafe" | "safe">("safe");
  const [byzantineFlags, setByzantineFlags] = useState<boolean[]>([false, false, false, true]);
  const nWit = quorumMode === "unsafe" ? 3 : 4;
  const kWit = quorumMode === "unsafe" ? 2 : 3;
  const fMax = 1;
  const formulaSafe = 2 * kWit > nWit + fMax;
  const activeByzantineCount = byzantineFlags.slice(0, nWit).filter(Boolean).length;

  function toggleWitness(idx: number) {
    setByzantineFlags((prev) => prev.map((v, i) => (i === idx ? !v : v)));
  }

  const quorumAnalysis = (() => {
    if (!formulaSafe && activeByzantineCount >= 1) {
      return {
        blocked: false,
        title: "SPLIT-VIEW VULNERABILITY DETECTED (Equivocation Possible)",
        detail: `n=${nWit}, k=${kWit}, f=${fMax} violates 2k > n + f (2*${kWit} = ${2 * kWit} <= ${nWit + fMax}). Two k=${kWit} quorums Q1 and Q2 can intersect ONLY at a single Byzantine witness — proving two divergent checkpoints simultaneously!`,
        theorem: "TrustLog.two_k_gt_n_insufficient_with_one_byzantine",
      };
    }
    if (activeByzantineCount > fMax) {
      return {
        blocked: false,
        title: `BYZANTINE THRESHOLD EXCEEDED (${activeByzantineCount} > f=${fMax})`,
        detail: `You marked ${activeByzantineCount} Byzantine witnesses, exceeding the policy's fault assumption f=${fMax}. Deploy n=7, k=5 for f=2.`,
        theorem: "TrustLog.witness_quorum_anti_equivocation",
      };
    }
    const overlapMin = 2 * kWit - nWit - fMax;
    return {
      blocked: true,
      title: `409 Conflict · Split-View Blocked (${overlapMin} Guaranteed Honest Overlap)`,
      detail: `2*${kWit} = ${2 * kWit} > ${nWit} + ${fMax} = ${nWit + fMax}. Any pair of k=${kWit} quorums shares >= ${overlapMin} honest witness(es) refusing conflicting roots at the same tree_size with HTTP 409 Conflict.`,
      theorem: "TrustLog.witness_quorum_anti_equivocation",
    };
  })();

  // Demo 3: Multi-Shard Nullifier Race Simulator
  const [shardMap, setShardMap] = useState<Map<string, ShardEntry>>(() => new Map());
  const [lastEta, setLastEta] = useState(artifacts.evidenceBundle.spendReceipt.etaHex);
  const [lastTx, setLastTx] = useState(artifacts.evidenceBundle.spendReceipt.txDigestHex);
  const [shardLog, setShardLog] = useState<string[]>([
    "Initialized 8 deterministic shards: shard_id = u32_be(eta[0..4]) % 8",
  ]);
  const [anchoredEpochs, setAnchoredEpochs] = useState<number>(0);

  function shardForHex(hex: string): number {
    const val = parseInt(hex.slice(0, 8), 16) >>> 0;
    return val % 8;
  }

  function pushShardEvent(msg: string) {
    setShardLog((prev) => [msg, ...prev].slice(0, 6));
  }

  async function fireSpend(mode: "new" | "retry" | "conflict") {
    const eta =
      mode === "new"
        ? await sha256Hex(`eta-${Date.now()}-${Math.random()}`)
        : lastEta;
    const tx =
      mode === "conflict"
        ? await sha256Hex(`evil-tx-${Date.now()}`)
        : mode === "new"
          ? await sha256Hex(`honest-tx-${Date.now()}`)
          : lastTx;
    const sId = shardForHex(eta);
    const existing = shardMap.get(eta);

    if (!existing) {
      const next = new Map(shardMap);
      next.set(eta, { etaHex: eta, txDigestHex: tx, shardId: sId, commitCount: 1 });
      setShardMap(next);
      setLastEta(eta);
      setLastTx(tx);
      pushShardEvent(`[200 OK] Shard ${sId}: CONSUMED eta=${eta.slice(0, 12)}... (commitCount=1)`);
    } else if (existing.txDigestHex === tx) {
      pushShardEvent(`[200 OK · Idempotent] Shard ${sId}: returned persisted SpendReceipt for eta=${eta.slice(0, 12)}...`);
    } else {
      pushShardEvent(`[409 DoubleSpendConflict] Shard ${sId}: rejected tx ${tx.slice(0, 10)}... != committed ${existing.txDigestHex.slice(0, 10)}...`);
    }
  }

  async function fireBurst() {
    const next = new Map(shardMap);
    let added = 0;
    for (let i = 0; i < 16; i++) {
      const eta = await sha256Hex(`burst-${Date.now()}-${i}-${Math.random()}`);
      const tx = await sha256Hex(`burst-tx-${i}`);
      const sId = shardForHex(eta);
      next.set(eta, { etaHex: eta, txDigestHex: tx, shardId: sId, commitCount: 1 });
      added++;
    }
    setShardMap(next);
    pushShardEvent(`[BURST] Committed ${added} concurrent spends uniformly via u32_be(eta[0..4]) % 8`);
  }

  function anchorShards() {
    const nextEpoch = anchoredEpochs + 1;
    const next = new Map(shardMap);
    for (const [k, v] of next.entries()) {
      if (!v.anchoredEpoch) next.set(k, { ...v, anchoredEpoch: nextEpoch });
    }
    setShardMap(next);
    setAnchoredEpochs(nextEpoch);
    pushShardEvent(`[ANCHOR] Emitted SpendBatchAnchor(epoch=${nextEpoch}) to witnessed TrustLog`);
  }

  const shardCounts = Array.from({ length: 8 }, (_, s) => {
    let total = 0;
    let unanchored = 0;
    for (const v of shardMap.values()) {
      if (v.shardId === s) {
        total++;
        if (!v.anchoredEpoch) unanchored++;
      }
    }
    return { shardId: s, total, unanchored };
  });

  // Demo 4: W3C VCDM 2.0 / OpenID4VP Envelope Inspector
  const [vcdmTab, setVcdmTab] = useState<"delegation" | "batch" | "vp" | "receipts">("delegation");

  return (
    <div className="sandbox-shell" id="sandboxes">
      <div className="sim-tabs" role="tablist" aria-label="Interactive security sandboxes">
        <button type="button" onClick={() => setSandbox("breach")} className={sandbox === "breach" ? "sim-tab active" : "sim-tab"}>
          <span>01</span> Endpoint Breach &amp; Zero-Utility
        </button>
        <button type="button" onClick={() => setSandbox("quorum")} className={sandbox === "quorum" ? "sim-tab active" : "sim-tab"}>
          <span>02</span> Byzantine Quorum (2k &gt; n + f)
        </button>
        <button type="button" onClick={() => setSandbox("shards")} className={sandbox === "shards" ? "sim-tab active" : "sim-tab"}>
          <span>03</span> 8-Shard Nullifier Race
        </button>
        <button type="button" onClick={() => setSandbox("vcdm")} className={sandbox === "vcdm" ? "sim-tab active" : "sim-tab"}>
          <span>04</span> VCDM 2.0 &amp; RFC 9942 Inspector
        </button>
      </div>

      {sandbox === "breach" && (
        <div className="sandbox-card">
          <div className="sandbox-grid">
            <div className="sandbox-controls-col">
              <div className="story-eyebrow"><ShieldAlert size={13} /> COMPROMISE &amp; TAMPER CONTROLS</div>
              <h3>Simulate Host Exfiltration or MITM Mutation</h3>
              <div className="toggle-list">
                <label className="sandbox-toggle">
                  <input type="checkbox" checked={compMaster} onChange={(e) => setCompMaster(e.target.checked)} />
                  <span>Compromise Host A (<code>master</code> identity key leaked)</span>
                </label>
                <label className="sandbox-toggle">
                  <input type="checkbox" checked={compHalfA} onChange={(e) => setCompHalfA(e.target.checked)} />
                  <span>Compromise Host B (<code>skA_i</code> leaf factor leaked)</span>
                </label>
                <label className="sandbox-toggle">
                  <input type="checkbox" checked={compHalfB} onChange={(e) => setCompHalfB(e.target.checked)} />
                  <span>Compromise Enclave C (<code>skB_i</code> leaf factor leaked)</span>
                </label>
                <label className="sandbox-toggle">
                  <input type="checkbox" checked={postSpendScrape} onChange={(e) => setPostSpendScrape(e.target.checked)} />
                  <span>Post-spend memory scrape (extract keys AFTER spend)</span>
                </label>
              </div>
              <div className="field-pair">
                <label>
                  <span>Beneficiary Account (D_tx bound)</span>
                  <input value={recipient} onChange={(e) => setRecipient(e.target.value)} />
                </label>
                <label>
                  <span>Amount Minor Units</span>
                  <input value={amount} onChange={(e) => setAmount(e.target.value)} />
                </label>
              </div>
              <div className="sim-controls" style={{ marginTop: 14 }}>
                <button type="button" className="sim-btn" onClick={evaluateBreach}>Evaluate Spend Attempt</button>
                <button
                  type="button"
                  className="sim-btn secondary"
                  onClick={() => {
                    setCompMaster(false);
                    setCompHalfA(false);
                    setCompHalfB(false);
                    setRecipient("US89-SUPPLIER-4821");
                    setAmount("850000");
                    setPostSpendScrape(false);
                    setBreachConsumed(false);
                    setBreachVerdict({
                      ok: false,
                      code: "RESET (UNSPENT)",
                      msg: "Clean 3-of-3 note ready. Click Evaluate Spend Attempt to authorize once.",
                      theorem: "Authorization.verifyCore_complete",
                    });
                  }}
                >
                  <RefreshCw size={13} /> Clean Reset (3-of-3 Honest)
                </button>
              </div>
            </div>

            <div className="sandbox-output-col">
              <div className="story-eyebrow"><Cpu size={13} /> LIVE WEB CRYPTO SHA-256 VERIFIER</div>
              <div className="sandbox-digest-box">
                <span>Canonical SHA-256 Tx Digest:</span>
                <code>{breachDigest}</code>
              </div>
              <div className="sandbox-digest-box">
                <span>Nullifier State:</span>
                <code>{breachConsumed ? "CONSUMED (commitCount = 1)" : "UNSPENT (commitCount = 0)"}</code>
              </div>
              <div className={`sandbox-verdict ${breachVerdict.ok ? "ok" : "reject"}`}>
                <strong>
                  {breachVerdict.ok ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
                  {breachVerdict.code}
                </strong>
                <p>{breachVerdict.msg}</p>
                <small>Lean 4 Proof: <code>{breachVerdict.theorem}</code></small>
              </div>
            </div>
          </div>
        </div>
      )}

      {sandbox === "quorum" && (
        <div className="sandbox-card">
          <div className="sandbox-grid">
            <div className="sandbox-controls-col">
              <div className="story-eyebrow"><Users size={13} /> BYZANTINE WITNESS QUORUM LAB</div>
              <h3>Compare Naive <code>2k &gt; n</code> vs. Torn Note <code>2k &gt; n + f</code></h3>
              <div className="sim-controls" style={{ margin: "12px 0 16px" }}>
                <button
                  type="button"
                  className={quorumMode === "unsafe" ? "sim-btn" : "sim-btn secondary"}
                  onClick={() => setQuorumMode("unsafe")}
                >
                  Naive Config (n=3, k=2, f=1)
                </button>
                <button
                  type="button"
                  className={quorumMode === "safe" ? "sim-btn" : "sim-btn secondary"}
                  onClick={() => setQuorumMode("safe")}
                >
                  Torn Note Verified (n=4, k=3, f=1)
                </button>
              </div>
              <div className="witness-grid">
                {Array.from({ length: nWit }, (_, idx) => {
                  const isByz = byzantineFlags[idx];
                  return (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => toggleWitness(idx)}
                      className={`witness-node ${isByz ? "byzantine" : "honest"}`}
                    >
                      <span>Witness w_{idx}</span>
                      <strong>{isByz ? "BYZANTINE (Forks)" : "HONEST (409 on Fork)"}</strong>
                      <small>Click to toggle role</small>
                    </button>
                  );
                })}
              </div>
            </div>
            <div className="sandbox-output-col">
              <div className="story-eyebrow"><ShieldCheck size={13} /> FORMAL INTERSECTION CHECK</div>
              <div className="sandbox-digest-box">
                <span>BFT Threshold Evaluation:</span>
                <code>
                  2k = {2 * kWit} {formulaSafe ? ">" : "<="} n + f = {nWit + fMax} ({formulaSafe ? "SAFE" : "VULNERABLE"})
                </code>
              </div>
              <div className={`sandbox-verdict ${quorumAnalysis.blocked ? "ok" : "reject"}`}>
                <strong>
                  {quorumAnalysis.blocked ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
                  {quorumAnalysis.title}
                </strong>
                <p>{quorumAnalysis.detail}</p>
                <small>Lean 4 Theorem: <code>{quorumAnalysis.theorem}</code></small>
              </div>
            </div>
          </div>
        </div>
      )}

      {sandbox === "shards" && (
        <div className="sandbox-card">
          <div className="sandbox-controls-col" style={{ marginBottom: 18 }}>
            <div className="sim-trace-head" style={{ paddingBottom: 12 }}>
              <div>
                <div className="story-eyebrow"><Cpu size={13} /> DETERMINISTIC SHARDED MESH (M = 8)</div>
                <h3>Fire Spends, Retries &amp; Conflicting Double-Spends</h3>
              </div>
              <div className="sim-controls">
                <button type="button" className="sim-btn" onClick={() => fireSpend("new")}>1. New Spend</button>
                <button type="button" className="sim-btn secondary" onClick={() => fireSpend("retry")}>2. Retry Same Tx (200)</button>
                <button type="button" className="sim-btn secondary" onClick={() => fireSpend("conflict")}>3. Double-Spend Conflict (409)</button>
                <button type="button" className="sim-btn secondary" onClick={fireBurst}>Burst 16 Spends</button>
                <button type="button" className="sim-btn secondary" onClick={anchorShards}>Anchor Epoch Root</button>
              </div>
            </div>
          </div>

          <div className="shard-mesh-grid">
            {shardCounts.map((s) => (
              <div key={s.shardId} className={`shard-cell ${s.total > 0 ? "populated" : ""}`}>
                <span>SHARD {s.shardId}</span>
                <strong>{s.total} spent</strong>
                <small>{s.unanchored} unanchored</small>
              </div>
            ))}
          </div>

          <pre className="proof-code-box" style={{ marginTop: 14, maxHeight: 155 }}>
            {shardLog.join("\n")}
          </pre>
        </div>
      )}

      {sandbox === "vcdm" && (
        <div className="sandbox-card">
          <div className="proof-tab-row" style={{ marginBottom: 14 }}>
            <button type="button" className={vcdmTab === "delegation" ? "proof-tab-btn active" : "proof-tab-btn"} onClick={() => setVcdmTab("delegation")}>DelegationVc</button>
            <button type="button" className={vcdmTab === "batch" ? "proof-tab-btn active" : "proof-tab-btn"} onClick={() => setVcdmTab("batch")}>BatchManifestVc</button>
            <button type="button" className={vcdmTab === "vp" ? "proof-tab-btn active" : "proof-tab-btn"} onClick={() => setVcdmTab("vp")}>AuthorizationVp</button>
            <button type="button" className={vcdmTab === "receipts" ? "proof-tab-btn active" : "proof-tab-btn"} onClick={() => setVcdmTab("receipts")}>RFC 9942 + Shard Anchor</button>
          </div>

          <div className="sandbox-digest-box" style={{ marginBottom: 10 }}>
            <span><FileJson size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 6 }} />Extracted from <code>pillars/01-core/proofs/evidence_bundle.json</code> (verified in {artifacts.evidenceBundle.offlineVerifyReleaseMs} ms --release)</span>
          </div>

          {vcdmTab === "delegation" && (
            <pre className="proof-code-box">
{JSON.stringify({
  credentialType: ["VerifiableCredential", "TornNoteDelegationCredential"],
  contentType: "application/vc+cose (tag 18, alg: -8 EdDSA)",
  issuerRootDid: artifacts.evidenceBundle.rootDid,
  delegateDid: artifacts.evidenceBundle.delegateDid,
  witnessPolicy: artifacts.evidenceBundle.witnessPolicy,
  coseHeader: artifacts.evidenceBundle.decodedHeaders[0],
}, null, 2)}
            </pre>
          )}
          {vcdmTab === "batch" && (
            <pre className="proof-code-box">
{JSON.stringify({
  credentialType: ["VerifiableCredential", "TornNoteBatchManifestCredential"],
  batchId: artifacts.evidenceBundle.spendReceipt.batchId,
  merkleRootHex: artifacts.goldenVector.core.rootHex,
  noteCount: artifacts.goldenVector.core.noteCount,
  coseHeader: artifacts.evidenceBundle.decodedHeaders[1],
}, null, 2)}
            </pre>
          )}
          {vcdmTab === "vp" && (
            <pre className="proof-code-box">
{JSON.stringify({
  presentationType: ["VerifiablePresentation", "TornNoteAuthorizationPresentation"],
  contentType: "application/vp+cose (OpenID4VP)",
  holderDid: artifacts.evidenceBundle.holderDid,
  nonce: artifacts.evidenceBundle.nonce,
  aud: artifacts.evidenceBundle.aud,
  spendReceipt: artifacts.evidenceBundle.spendReceipt,
  coseHeader: artifacts.evidenceBundle.decodedHeaders[2],
}, null, 2)}
            </pre>
          )}
          {vcdmTab === "receipts" && (
            <pre className="proof-code-box">
{JSON.stringify({
  origin: artifacts.evidenceBundle.origin,
  checkpointTreeSize: artifacts.evidenceBundle.checkpointTreeSize,
  checkpointRootHex: artifacts.evidenceBundle.checkpointRootHex,
  spendBatchAnchor: artifacts.evidenceBundle.anchor,
  rfc9942Headers: artifacts.evidenceBundle.decodedHeaders.slice(3),
}, null, 2)}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
