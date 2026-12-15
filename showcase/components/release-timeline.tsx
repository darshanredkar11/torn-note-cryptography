"use client";

import { useState } from "react";
import { ArrowUpRight, CheckCircle2, Layers } from "lucide-react";
import artifacts from "@/lib/artifacts.json";

const releases = [
  {
    version: "v1.0.0 GA",
    title: "Frozen Wire Contract, Distroless Deploy & Single-Core SDKs",
    badge: "CURRENT GA · GATES G1–G4 PASS",
    seed: artifacts.gaReleaseV1.seed,
    problemSolved:
      "Freezes the canonical CBOR/COSE & HTTP/OAuth 2.0 wire contract with BLAKE3 + SHAKE256 golden vectors, ships production Docker/Helm/Envoy packaging, and unifies WASM/TypeScript, Swift, Kotlin, Python, and Java 22 FFM / Spring Boot under one audited torn-note-sdk-core binary.",
    highlights: [
      `Gate G1 Wire Contract Parity: ${artifacts.gaReleaseV1.blake3VpBytes.toLocaleString()} B BLAKE3 VP & ${artifacts.gaReleaseV1.shake256VpBytes.toLocaleString()} B SHAKE256 VP project cleanly to ${artifacts.gaReleaseV1.accessTokenB64uBytes} B (${artifacts.gaReleaseV1.opaqueTokenCborBytes} B CBOR) tokens`,
      "Track A Production Deploy: multi-stage gcr.io/distroless/cc-debian12:nonroot image, Helm Chart v1.0.0 (Headless SRV + /readyz + Vault CSI + ServiceMonitor) & Envoy ext_authz sidecar",
      `Gate G2–G4 Full Regression: ${artifacts.rustWorkspace.testsPassed}/${artifacts.rustWorkspace.testsPassed} Rust tests (${artifacts.rustWorkspace.crates} crates, 0 warnings), ${artifacts.lean.theoremCount} Lean 4 theorems (0 sorry), 54/54 Node tests & Python ctypes FFI E2E`,
    ],
    docUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/products/passwordless-sidecar/docs/WIRE_CONTRACT_V1.md",
    docLabel: "Read Frozen v1 Wire Contract",
  },
  {
    version: "v0.6.0",
    title: "Entangled State-Vector Mesh & torn-note-server Proxy",
    badge: "GATES M1–M5 PASS",
    seed: artifacts.entangledMesh.seed,
    problemSolved:
      "Replaces heavy Raft/consensus coordination with deterministic XOR peer discovery, Klein-gated peer admission, 32-byte commutative Psi_t accumulators, 1-RTT /readyz hydration (503 -> 200), multi-tenant KeyRing rotation, Prometheus /metrics, and SIEM streaming.",
    highlights: [
      `Gate M1–M2: Identical Psi_t transfers ${artifacts.entangledMesh.identicalSyncBytes} B (${artifacts.entangledMesh.identicalSyncUs} us); 1,000 diffs sync in ${artifacts.entangledMesh.delta1000SyncMs} ms; cold /readyz hydration finishes in ${artifacts.entangledMesh.coldHydrationMs} ms`,
      `Gate M3–M4: Zero-downtime K_trap / JWKS rotation + Tenant A/B isolation; single torn-note-server absorbs ${artifacts.entangledMesh.serverShadowReqSec.toLocaleString()} req/s shadow load`,
      `Lean 4 Gate M5 EntangledMesh.lean proves 4 theorems (psi_order_independent_convergence, hydration_guarantees_no_stale_spend, tenant_isolation_noninterference, rogue_join_never_mutates_mesh_state)`,
    ],
    docUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/03-mesh/docs/ENTANGLED_MESH_SERVER.md",
    docLabel: "Read v0.6.0 Mesh & Proxy Spec",
  },
  {
    version: "v0.5.0",
    title: "Surgical Leaf Decoys & Pre-Expired Single-Pass Revocation",
    badge: "GATES R1–R5 PASS",
    seed: artifacts.surgicalRevocation.seed,
    problemSolved:
      "Eliminates nuclear root/batch CRL outages. Leaves arrive pre-expired (single_pass_ttl=1), know only their own (aud, route_scope, epoch_t, leaf_idx) address, and let operators surgically flip a single leaf onto σ = -1 with zero collateral impact on siblings.",
    highlights: [
      `Gate R3 Sibling Isolation: decoying L_3 flips L_3 to σ = -1 (0 NullifierRegistry writes) while ${artifacts.surgicalRevocation.healthySiblingsPassed}/9 healthy siblings pass on σ = +1`,
      `Gate R4 Bounded O(window) Eviction: ${artifacts.surgicalRevocation.totalDecoysProcessed.toLocaleString()} decoys across 1,000 epochs retain only ${artifacts.surgicalRevocation.retainedBuckets} buckets (${artifacts.surgicalRevocation.retainedLeaves.toLocaleString()} leaves, ${artifacts.surgicalRevocation.retainedHeapBytes.toLocaleString()} B)`,
      `Lean 4 Gate R5 SurgicalRevocation.lean proves 4 theorems (0 sorry, 0 custom axioms; healthy p50=${artifacts.surgicalRevocation.healthyP50Ms} ms vs decoyed ${artifacts.surgicalRevocation.decoyedP50Ms} ms)`,
    ],
    docUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/01-core/docs/SURGICAL_LEAF_DECOY_REVOCATION.md",
    docLabel: "Read v0.5.0 Surgical Decoy Spec",
  },
  {
    version: "v0.4.0",
    title: "Post-Quantum Passwordless Adapter",
    badge: "GATES A1–A5 PASS",
    seed: artifacts.passwordlessAdapter.seed,
    problemSolved:
      "Bridges 190,651 B Plonky3 COSE presentations into existing enterprise IAMs (Okta, Keycloak, Spring Boot, Ping) without breaking 4 KB header budgets or crashing legacy JWKS parsers.",
    highlights: [
      `RFC 8693 Token Exchange projects ${artifacts.passwordlessAdapter.coseVpBytes.toLocaleString()} B COSE VPs -> ${artifacts.passwordlessAdapter.accessTokenB64uBytes} B (<300 B) opaque Bearer tokens`,
      `HTTP 200 OK wire & timing symmetry: +1 p50=${artifacts.passwordlessAdapter.tokenRealP50Ms} ms vs -1 p50=${artifacts.passwordlessAdapter.tokenShadowP50Ms} ms (${artifacts.passwordlessAdapter.tokenCombinedReqSec} req/s)`,
      `RFC 7662 Introspection (${artifacts.passwordlessAdapter.introspectReqSec.toLocaleString()} req/s) + RFC 9964 isolated AKP JWKS + Lean 4 PasswordlessAdapter.lean (4 theorems, 0 sorry)`,
    ],
    docUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/products/passwordless-sidecar/docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md",
    docLabel: "Read v0.4.0 Adapter Spec",
  },
  {
    version: "v0.3.5",
    title: "Klein Bottle Cryptographic State Machine",
    badge: "GATES K1–K5 PASS",
    seed: artifacts.kleinBottle.seed,
    problemSolved:
      "Neutralizes autonomous AI red-team probing by eliminating HTTP 401/403 and fast-fail timing oracles—absorbing probes onto a stateless O(1) -1 shadow manifold that self-intersects at D_neck.",
    highlights: [
      `ConstantTimeTwistPadder equalizes +1 (${artifacts.kleinBottle.realP50Ms} ms p50) and -1 (${artifacts.kleinBottle.shadowP50Ms} ms p50) over identically sized ${artifacts.kleinBottle.tokenWireBytes} B / ${artifacts.kleinBottle.challengeWireBytes} B frames`,
      `110,000-request bot swarm (${artifacts.kleinBottle.swarmThroughputReqSec.toLocaleString()} req/s) writes ${artifacts.kleinBottle.registryNullifierDelta} nullifiers & ${artifacts.kleinBottle.serverStructBytes} B server RAM vs ${artifacts.kleinBottle.botCumulativeDepth10Bytes.toLocaleString()} B bot labyrinth`,
      `Gate K5 Lean 4 KleinBottle.lean proves shadow absorption & zero registry pollution (6 theorems, 0 sorry)`,
    ],
    docUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/02-klein-bottle/docs/KLEIN_BOTTLE_STATE_MACHINE.md",
    docLabel: "Read v0.3.5 Klein Bottle Spec",
  },
  {
    version: "v0.3.0",
    title: "Zero-Handshake Multi-Epoch Offline PQC (Plonky3 AIR)",
    badge: "GATE 4 SOUNDNESS FIXED",
    seed: artifacts.plonky3Scaling.seed,
    problemSolved:
      "Replaces the unconstrained fri_stark.rs prototype with sound Plonky3 0.8.0 KoalaBear Poseidon2 AIRs + O(1) forward-secret epoch folding for offline autonomy up to t = 365.",
    highlights: [
      "TornNoteRatchetAir enforces (C_0, S_t, N_{t,j}, eta, t_max, max_k, aud, nonce, channel_binding) inside polynomial constraints; zero-trace exploit rejected (false)",
      "Ratchet t=365: BLAKE3 7.708 ms prove / 1.694 ms verify (149,959 B COSE); SHAKE256 22.080 ms prove / 2.125 ms verify",
      "O(1) Folded EpochStepAir + SpendStepAir stays constant at 124 KB RAM across t=1..365 (0.825 ms fold / 0.846 ms spend prove)",
    ],
    docUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/01-core/docs/releases/v0.3.0-plonky3-offline-pqc.md",
    docLabel: "Read v0.3.0 Plonky3 Spec",
  },
  {
    version: "v0.2.0",
    title: "Adversarial Hardening & Curve-Free PQC Foundation",
    badge: "GATES 1–3 & 5 PASS",
    seed: artifacts.hardeningV020.seed,
    problemSolved:
      "Hardens nullifier-registry, trust-log, and vc-envelope against endpoint clock skew, boundary rollover races, partitioned edge gossip poisoning, AiTM relay phishing, and BN254 breaks.",
    highlights: [
      `Gate 1 & 2: EpochGate blocks ${artifacts.hardeningV020.gate1PrecomputeUs} us future ratchet pre-computation; 10,000-device rollover hits ${artifacts.hardeningV020.gate2RolloverOpsSec.toLocaleString()} ops/s (0 boundary replays, peak ${artifacts.hardeningV020.gate2PeakRetained}/96 buckets)`,
      `Gate 3 & 5: 10 partitioned edges converge in ${artifacts.hardeningV020.gate3GossipConvergenceMs} ms rejecting rogue gossip; 3/3 1-bit AiTM mutations fail`,
      "Ships SignatureSuite::HybridPq (Ed25519 + SLH-DSA-SHA2-FORS), tripwire decoys, velocity breakers, BlindRelay & ShardWal",
    ],
    docUrl: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/pillars/01-core/docs/releases/v0.2.0-hardening.md",
    docLabel: "Read v0.2.0 Hardening Spec",
  },
];

export function ReleaseTimeline() {
  const [selected, setSelected] = useState(releases[0].version);
  const active = releases.find((r) => r.version === selected) ?? releases[0];

  return (
    <section className="story-simulations" id="release-timeline">
      <div className="story-container">
        <div className="story-section-heading">
          <div className="story-eyebrow">
            <Layers size={12} style={{ display: "inline", verticalAlign: "-2px", marginRight: 5 }} />
            RELEASE-WISE ARCHITECTURE EVOLUTION · v0.2.0 → v1.0.0 GA
          </div>
          <h2>Trace every defense milestone <span>in 60 seconds.</span></h2>
          <p>
            Verified across <strong>{artifacts.rustWorkspace.testsPassed}/{artifacts.rustWorkspace.testsPassed} Rust tests</strong> ({artifacts.rustWorkspace.crates} crates) and <strong>{artifacts.lean.theoremCount} Lean 4 theorems</strong> ({artifacts.lean.modules.length} modules, 0 <code>sorry</code>).
          </p>
        </div>

        <div className="sim-tabs">
          {releases.map((r) => (
            <button
              key={r.version}
              type="button"
              onClick={() => setSelected(r.version)}
              className={selected === r.version ? "sim-tab active" : "sim-tab"}
            >
              {r.version} · {r.title.split("(")[0].trim()}
            </button>
          ))}
        </div>

        <div className="sandbox-card">
          <div className="sim-trace-head">
            <div>
              <div className="story-eyebrow">{active.version} · {active.badge} · SEED={active.seed}</div>
              <h3>{active.title}</h3>
            </div>
            <a className="doc-pill" href={active.docUrl} target="_blank" rel="noreferrer">
              {active.docLabel} <ArrowUpRight size={13} />
            </a>
          </div>

          <p style={{ margin: "10px 0 16px", color: "#cfe0dc", fontSize: 13, lineHeight: 1.65 }}>
            {active.problemSolved}
          </p>

          <div style={{ display: "grid", gap: 10 }}>
            {active.highlights.map((h) => (
              <div
                key={h}
                style={{
                  display: "flex",
                  gap: 10,
                  alignItems: "flex-start",
                  padding: "10px 12px",
                  borderRadius: 10,
                  background: "rgba(7, 13, 19, 0.78)",
                  border: "1px solid rgba(155, 241, 212, 0.16)",
                  fontSize: 12,
                  color: "#e2eeeb",
                }}
              >
                <CheckCircle2 size={15} style={{ color: "#9bf1d4", flexShrink: 0, marginTop: 1 }} />
                <span>{h}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
