"use client";

import { useMemo, useState } from "react";
import { Check, Copy, Search } from "lucide-react";
import artifacts from "@/lib/artifacts.json";

const useCases = [
  {
    id: "ai-breach",
    tab: "01 · AI Endpoint Defense",
    title: "AI-Accelerated Endpoint Compromise & Session/API Key Theft",
    failure: "Conventional bearer tokens, OAuth sessions, and hot API keys grant unbounded future authority once malware scrapes process memory.",
    solution: "Separates long-lived `master` from pre-issued single-use leaf keys `(A_i, B_i)` across hosts. Capturing `< 3` keys yields zero spendable capability (`strict_subset_insufficiency`), and post-spend keys are permanently dead (`409 DoubleSpendConflict`).",
    chain: ["Host A (master stolen) -> Rejected", "Host B (A_i) + Enclave C (B_i) -> 3-of-3", "eta committed -> Post-spend keys worthless"],
    metric: "9.506 ms Rust E2E · Zero Spend Utility on Partial Compromise",
  },
  {
    id: "tokenization",
    tab: "02 · High-Freq Tokenization",
    title: "High-Frequency Tokenization Without Blockchain Consensus Overhead",
    failure: "EVM L1/L2 and permissioned Hyperledger Fabric/Besu chains pay for global ordering, full state replication, and gas/peer endorsement on every transfer.",
    solution: "Decouples verifiable supply (`RFC 9943` TrustLog + `RFC 9942` COSE Receipts) from linearizable single-spend safety via deterministic `u32_be(eta[0..4]) % M` shards—zero cross-shard locks.",
    chain: ["BatchManifest (R, N)", "RFC 9942 Receipt + O(log N) Proof", "Deterministic Shard -> SpendReceipt"],
    metric: `+${artifacts.benchmarks.java.overheadUs} us/op (+${artifacts.benchmarks.java.overheadPct}%) vs 3-of-3 Ed25519 · 69,527.7 nullifier ops/sec`,
  },
  {
    id: "treasury",
    tab: "03 · Treasury Governance",
    title: "Enterprise Treasury, B2B Payments & Delegated Spend Caps",
    failure: "Compromised ERP middleware mutates beneficiary IBANs between human approval and wire dispatch or exceeds quarterly minting budgets silently.",
    solution: "Tier 0 HSM caps subsidiaries with `DelegationCert` (`max_note_count`, `max_batches`), while separated devices independently verify `BE32` canonical `TransactionEnvelopeV1` fields—catching coordinator account swaps pre-spend.",
    chain: ["Root HSM -> DelegationCert Cap", "Approvers Check Canonical D_tx", "Wire Gate Recomputes D_tx Snapshot"],
    metric: "2.341 ms Treasury Substitution Guard · Preventive RFC 9943 Quota",
  },
  {
    id: "eudi",
    tab: "04 · EUDI / VCDM 2.0 Wallet",
    title: "Privacy-Preserving Offline Wallet Authorization (EUDI & OpenID4VP)",
    failure: "OIDC phone-home leaks user activity to issuers, while naive offline credentials allow silent multi-spend or static key correlation across merchants.",
    solution: "Packs `[DelegationVc, BatchManifestVc]` (`application/vc+cose`) inside OpenID4VP `AuthorizationVp` (`application/vp+cose`) verified offline via C2SP tiles + `2k > n + f` freshness, plus optional Groth16 ZK unlinkability.",
    chain: ["Wallet (nonce, aud)", "Offline VCDM + RFC 9942 + Tiles", "Optional Groth16 Unlinkability (11.45 ms)"],
    metric: "1.517 ms Cold COSE Bundle Verify · 11.45 ms Warm Groth16 Pairing",
  },
  {
    id: "audit",
    tab: "05 · CDN Merkle Audit",
    title: "Cross-Organization Auditability Without Shared Mutable Databases",
    failure: "Nightly SFTP reconciliation and bilateral SQL databases suffer timestamp disputes and silent backdating during disputes or outages.",
    solution: "Commits `DelegationCert`, `BatchManifest`, `RevocationEvent`, and periodic shard `SpendBatchAnchor` roots into immutable 256-entry C2SP `tlog-tiles` served over CDN/S3 with `2k > n + f` witness anti-equivocation.",
    chain: ["Nullifier Shards -> Epoch Root", "SpendBatchAnchor -> TrustLog", "Static CDN Tiles -> External Auditor"],
    metric: "8 / 8 Shards Anchored · RFC 6962 SUBPROOF Consistency",
  },
];

const leanCatalog = [
  { module: "Merkle", name: "encodeTuple_injective", bug: false, summary: "4-byte BE32 length prefixing guarantees injective tuple serialization.", axioms: "propext, Classical.choice, Quot.sound" },
  { module: "Merkle", name: "odd_leaf_duplication_root_collision", bug: true, summary: "Bug #1 Counterexample: odd-leaf H(last, last) collides padded index slots -> fixed with EMPTY_LEAF (0x02) + strict depth/index bounds.", axioms: "propext, Quot.sound" },
  { module: "Authorization", name: "strict_subset_insufficiency", bug: false, summary: "All 7 strict subsets of {master, A, B} fail verification under EUFCMA.", axioms: "propext, Classical.choice, Quot.sound" },
  { module: "Authorization", name: "no_out_of_inventory_fabrication", bug: false, summary: "Even compromised master + rogue (skA', skB') cannot forge outside root R.", axioms: "propext, Classical.choice, Quot.sound" },
  { module: "SpendStateMachine", name: "reachable_store_invariant", bug: false, summary: "Inductive trace invariant enforcing commitCount(k) <= 1 and immutable terminal state.", axioms: "propext, Quot.sound" },
  { module: "ZKRelation", name: "nullifier_uniquely_binds_note_secrets", bug: false, summary: "Equal eta under Poseidon injectivity forces identical (x, zA, zB, noteId, batchId).", axioms: "NONE (pure constructive proof)" },
  { module: "ZKRelation", name: "selector_malleable_without_boolean_constraint", bug: true, summary: "Bug #2 Counterexample: omitting b*(b-1)=0 in PrivateMerkleMembership allows b=2 forgery.", axioms: "propext, Quot.sound" },
  { module: "ZKRelation", name: "circom_rejects_zero_scalar", bug: true, summary: "Bug #3 Fix: added IsZero() to ValidBabyJubScalar so s=0 identity points are rejected.", axioms: "NONE" },
  { module: "ShamirGF256", name: "shamir_two_of_three_perfect_secrecy", bug: false, summary: "Uniform < t Shamir shares leak zero Shannon entropy about AES-256 DEK (GF 0x11b).", axioms: "propext (+ bv_decide LRAT for concrete Byte arithmetic)" },
  { module: "TrustLog", name: "consistency_proof_sound", bug: false, summary: "Verified RFC 6962 SUBPROOF forces strict entry-for-entry prefix extension xs <+: ys.", axioms: "propext, Classical.choice, Quot.sound" },
  { module: "TrustLog", name: "two_k_gt_n_insufficient_with_one_byzantine", bug: true, summary: "Bug #4 Counterexample: n=3, k=2 allows split-view fork via f=1 Byzantine witness -> requires 2k > n + f.", axioms: "propext, Classical.choice, Quot.sound" },
  { module: "TrustLog", name: "unpoliced_log_allows_over_issuance", bug: true, summary: "Bug #5 Counterexample: signature-only logs permit quota breach -> fixed with RFC 9943 RegistrationPolicy.", axioms: "propext, Classical.choice, Quot.sound" },
  { module: "TrustLog", name: "delegation_quota_invariant", bug: false, summary: "PolicyAdmittedLog enforces cumulative batches <= capBatches and notes <= capBatches*capNotes.", axioms: "propext, Classical.choice, Quot.sound" },
];

const cliCommands = [
  { label: "Lean 4 Formal Build", cmd: "cd lean && lake clean && lake build" },
  { label: "Rust 3-Crate Workspace", cmd: "cd rust && cargo test --offline --workspace --all-targets" },
  { label: "Offline Evidence Verifier", cmd: "cd rust && cargo run --offline --release --bin generate_and_verify_proofs -- --verify-only" },
  { label: "Circom + Groth16 Verify", cmd: "cd zk/circuit && npm test && npm run verify-proof" },
  { label: "Full Interactive Simulation Suite", cmd: "./simulations/run_simulations.sh --scenario all" },
];

export function UseCasesAndBenchmarks() {
  const [useCaseId, setUseCaseId] = useState(useCases[0].id);
  const [modFilter, setModFilter] = useState("ALL");
  const [bugsOnly, setBugsOnly] = useState(false);
  const [search, setSearch] = useState("");
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const activeUc = useCases.find((u) => u.id === useCaseId) ?? useCases[0];

  const filteredTheorems = useMemo(() => {
    return leanCatalog.filter((t) => {
      if (modFilter !== "ALL" && t.module !== modFilter) return false;
      if (bugsOnly && !t.bug) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return t.name.toLowerCase().includes(q) || t.summary.toLowerCase().includes(q) || t.module.toLowerCase().includes(q);
      }
      return true;
    });
  }, [modFilter, bugsOnly, search]);

  function copyCmd(cmd: string) {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(cmd);
      setCopiedCmd(cmd);
      setTimeout(() => setCopiedCmd(null), 1600);
    }
  }

  return (
    <>
      <section className="story-trust-chain" id="use-cases">
        <div className="story-container">
          <div className="story-section-heading">
            <div className="story-eyebrow">SECTION C · ENTERPRISE USE CASES &amp; COMPARISON</div>
            <h2>Real-world architectures <span>without blockchain tax.</span></h2>
            <p>Explore the five enterprise problems solved in <code>BUSINESS_ARCHITECTURE_AND_USE_CASES.md</code> and compare Torn Note against blockchains and centralized IAM.</p>
          </div>

          <div className="sim-tabs">
            {useCases.map((u) => (
              <button
                key={u.id}
                type="button"
                onClick={() => setUseCaseId(u.id)}
                className={useCaseId === u.id ? "sim-tab active" : "sim-tab"}
              >
                {u.tab}
              </button>
            ))}
          </div>

          <div className="sandbox-card" style={{ marginBottom: 34 }}>
            <div className="sim-trace-head">
              <div>
                <div className="story-eyebrow">USE CASE ARCHITECTURAL BREAKDOWN</div>
                <h3>{activeUc.title}</h3>
              </div>
              <span className="sim-metric-pill">{activeUc.metric}</span>
            </div>
            <div className="uc-flow-strip">
              {activeUc.chain.map((step, i) => (
                <div key={step} className="uc-flow-chip">
                  <span>0{i + 1}</span>
                  <strong>{step}</strong>
                </div>
              ))}
            </div>
            <div className="status-columns" style={{ marginTop: 18 }}>
              <div>
                <div className="status-column-label planned">STATUS QUO FAILURE</div>
                <p style={{ margin: 0, color: "#c2b29a", fontSize: 12, lineHeight: 1.75 }}>{activeUc.failure}</p>
              </div>
              <div>
                <div className="status-column-label done">TORN NOTE DEFENSE</div>
                <p style={{ margin: 0, color: "#b6e8d5", fontSize: 12, lineHeight: 1.75 }}>{activeUc.solution}</p>
              </div>
            </div>
          </div>

          <div className="compare-table-wrap">
            <table className="compare-table">
              <thead>
                <tr>
                  <th>Dimension</th>
                  <th>Torn Note (Chain of Trust + Shards)</th>
                  <th>Public L1/L2 Blockchains</th>
                  <th>Hyperledger Fabric / Besu</th>
                  <th>Centralized IAM / KMS</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><strong>Consensus Scope</strong></td>
                  <td>Lightweight <code>2k &gt; n + f</code> log + O(1) per-shard nullifiers</td>
                  <td>Global total ordering across world state</td>
                  <td>Ordering service + multi-org endorsement</td>
                  <td>Single primary DB / KMS plane</td>
                </tr>
                <tr>
                  <td><strong>Offline Verification</strong></td>
                  <td><strong>O(log N) RFC 9942</strong> receipt + witness quorum</td>
                  <td>RPC node query / header sync</td>
                  <td>Peer ledger query</td>
                  <td>Online call to central auth server</td>
                </tr>
                <tr>
                  <td><strong>Host Breach Blast Radius</strong></td>
                  <td><strong>Zero spend utility</strong> under &lt; 3 factors; dead post-spend</td>
                  <td>Total drain of hot EOA key</td>
                  <td>Total drain if MSP cert stolen</td>
                  <td>Unbounded API abuse until TTL</td>
                </tr>
                <tr>
                  <td><strong>Compromised Issuer Cap</strong></td>
                  <td>Hard-capped by <code>DelegationCert</code> + public log</td>
                  <td>Requires smart contract cap</td>
                  <td>Bounded only by chaincode</td>
                  <td>Silent unbounded minting possible</td>
                </tr>
                <tr>
                  <td><strong>Privacy Model</strong></td>
                  <td>Hash-only logs + optional Circom Groth16</td>
                  <td>Public address/graph</td>
                  <td>Channel isolation</td>
                  <td>Issuer phone-home tracking</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section className="story-simulations" id="benchmarks">
        <div className="story-container">
          <div className="story-section-heading">
            <div className="story-eyebrow">SECTION D · MEASURED BENCHMARKS &amp; LEAN 4 PROOFS</div>
            <h2>Measured numbers from <span>actual test runs.</span></h2>
            <p>Every figure below is parsed from <code>docs/SIMULATION_AND_BENCHMARK_REPORT.md</code>, <code>proofs/</code>, and <code>docs/RESEARCH_WHITEPAPER.md</code> into <code>showcase/public/artifacts.json</code>.</p>
          </div>

          <div className="bench-grid">
            <div className="proof-inspector-panel">
              <div className="story-eyebrow">RUST --RELEASE SCENARIOS &amp; NODE / JAVA BASELINE</div>
              <div className="bar-list">
                {artifacts.benchmarks.rustScenarios.map((sc) => {
                  const widthPct = Math.min(100, Math.max(8, (sc.elapsedMs / 50) * 100));
                  return (
                    <div key={sc.id} className="bar-row">
                      <div className="bar-row-head">
                        <span>{sc.name}</span>
                        <code>{sc.elapsedMs} ms{sc.throughputOpsSec ? ` (${sc.throughputOpsSec.toLocaleString()} ops/s)` : ""}</code>
                      </div>
                      <div className="bar-track"><div className="bar-fill" style={{ width: `${widthPct}%` }} /></div>
                    </div>
                  );
                })}
                <div className="bar-row">
                  <div className="bar-row-head">
                    <span>Groth16 BN128 Witness / Prove / Warm Verify (pot15)</span>
                    <code>{artifacts.zk.witnessLatencyMs} / {artifacts.zk.proveLatencyMs} / {artifacts.zk.verifyWarmMs} ms</code>
                  </div>
                  <div className="bar-track"><div className="bar-fill blue" style={{ width: "82%" }} /></div>
                </div>
                <div className="bar-row">
                  <div className="bar-row-head">
                    <span>Java OpenJDK 21 Torn Note 3-of-3 (+{artifacts.benchmarks.java.overheadPct}% over 3-of-3 Ed25519)</span>
                    <code>{artifacts.benchmarks.java.tornNote3of3Us} us/op</code>
                  </div>
                  <div className="bar-track"><div className="bar-fill gold" style={{ width: "64%" }} /></div>
                </div>
                <div className="bar-row">
                  <div className="bar-row-head">
                    <span>Node.js Ed25519 Sign / Verify + 2-of-3 Bound Shamir Vault E2E</span>
                    <code>{artifacts.benchmarks.node.ed25519SignTxSec.toLocaleString()} / {artifacts.benchmarks.node.ed25519VerifyTxSec.toLocaleString()} tx/s · {artifacts.benchmarks.node.vaultTornNoteE2EOpsSec.toLocaleString()} vault/s</code>
                  </div>
                  <div className="bar-track"><div className="bar-fill" style={{ width: "54%" }} /></div>
                </div>
              </div>
            </div>

            <div className="proof-inspector-panel">
              <div className="story-eyebrow">SEARCHABLE LEAN 4 THEOREM &amp; BUG EXPLORER (0 SORRY)</div>
              <div className="theorem-filters">
                <div className="search-input-wrap">
                  <Search size={13} />
                  <input
                    placeholder="Filter theorems or counterexamples..."
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                </div>
                <select value={modFilter} onChange={(e) => setModFilter(e.target.value)}>
                  <option value="ALL">All 6 Modules</option>
                  <option value="Merkle">Merkle.lean</option>
                  <option value="Authorization">Authorization.lean</option>
                  <option value="SpendStateMachine">SpendStateMachine.lean</option>
                  <option value="ZKRelation">ZKRelation.lean</option>
                  <option value="ShamirGF256">ShamirGF256.lean</option>
                  <option value="TrustLog">TrustLog.lean</option>
                </select>
                <label className="sandbox-toggle" style={{ padding: "6px 10px" }}>
                  <input type="checkbox" checked={bugsOnly} onChange={(e) => setBugsOnly(e.target.checked)} />
                  <span>5 Caught Bugs Only</span>
                </label>
              </div>
              <div className="theorem-scroll">
                {filteredTheorems.map((t) => (
                  <div key={t.name} className={`theorem-card ${t.bug ? "bug" : ""}`}>
                    <div className="theorem-head">
                      <strong>{t.module}.<code>{t.name}</code></strong>
                      {t.bug && <span className="bug-pill">CAUGHT BUG</span>}
                    </div>
                    <p>{t.summary}</p>
                    <small>Axioms: <code>{t.axioms}</code></small>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="cli-repro-box">
            <div className="story-eyebrow" style={{ marginBottom: 12 }}>LOCAL REPRODUCTION COMMANDS (CLICK TO COPY)</div>
            <div className="cli-grid">
              {cliCommands.map((item) => {
                const copied = copiedCmd === item.cmd;
                return (
                  <button key={item.cmd} type="button" className="cli-card" onClick={() => copyCmd(item.cmd)}>
                    <div className="cli-card-top">
                      <span>{item.label}</span>
                      {copied ? <Check size={13} /> : <Copy size={13} />}
                    </div>
                    <code>$ {item.cmd}</code>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
