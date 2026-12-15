"use client";

import { useState } from "react";
import { Box, Check, Code2, Copy, Layers, ShieldCheck, Terminal } from "lucide-react";
import artifacts from "@/lib/artifacts.json";

const deployCards = [
  {
    id: "docker",
    eyebrow: "DISTROLESS CONTAINER",
    title: "Multi-Arch Stripped Runtime",
    detail: "Compiles torn-note-server in release mode and copies a single stripped static/distroless binary onto gcr.io/distroless/cc-debian12:nonroot (USER nonroot:nonroot).",
    cmd: "docker build -f products/passwordless-sidecar/src/deploy/Dockerfile -t torn-note-server:1.0.0 .",
    fileLink: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/products/passwordless-sidecar/src/deploy/Dockerfile",
    fileLabel: "products/passwordless-sidecar/src/deploy/Dockerfile",
  },
  {
    id: "helm",
    eyebrow: "KUBERNETES HELM CHART v1.0.0",
    title: "DNS SRV Mesh & /readyz Hydration",
    detail: "Deploys replicas with Headless Service DNS SRV auto-discovery, /healthz liveness, /readyz 1-RTT Psi_t readiness gating, Vault/KMS CSI secret mounts, and ServiceMonitor.",
    cmd: "helm upgrade --install torn-note products/passwordless-sidecar/src/deploy/helm/torn-note-server -n auth --create-namespace",
    fileLink: "https://github.com/darshanredkar11/torn-note-cryptography/tree/main/products/passwordless-sidecar/src/deploy/helm/torn-note-server",
    fileLabel: "products/passwordless-sidecar/src/deploy/helm/torn-note-server",
  },
  {
    id: "envoy",
    eyebrow: "ENVOY EXT_AUTHZ SIDECAR",
    title: "Zero-Code Upstream Protection",
    detail: "Enforces fail-closed Envoy v3 ext_authz against torn-note-server (/v1/oauth/introspect) so legacy services inherit post-quantum + Klein Bottle protection immediately.",
    cmd: "docker compose -f products/passwordless-sidecar/src/deploy/envoy/docker-compose.envoy.yml up",
    fileLink: "https://github.com/darshanredkar11/torn-note-cryptography/blob/main/products/passwordless-sidecar/src/deploy/envoy/envoy-ext-authz.yaml",
    fileLabel: "products/passwordless-sidecar/src/deploy/envoy/envoy-ext-authz.yaml",
  },
];

const sdkTabs = [
  {
    id: "wasm",
    label: "TypeScript / WASM",
    badge: "@torn-note/sdk · Browser & Node",
    snippet: `import { buildRfc8693TokenExchangeBody, exchangeTokenOverPostBody } from "@torn-note/sdk";

// Enforces POST-body COSE ingress strictly (never cookies or Authorization headers)
const body = buildRfc8693TokenExchangeBody({
  vpCose, aud: "https://api.tornnote.example", nonce,
  channelBindingHex, pqcProfile: "plonky3-blake3",
});
const { access_token } = await exchangeTokenOverPostBody({
  serverBaseUrl: "https://auth.example", vpCose, aud, nonce, channelBindingHex, pqcProfile: "plonky3-blake3"
});`,
    link: "https://github.com/darshanredkar11/torn-note-cryptography/tree/main/products/passwordless-sidecar/src/sdks/wasm",
  },
  {
    id: "java",
    label: "Java 22 FFM & Spring Boot",
    badge: "TornNoteClient + OncePerRequestFilter",
    snippet: `// 1. Device client via Java 22 Foreign Function & Memory (torn_note_sdk_core)
var client = new TornNoteClient(Path.of("libtorn_note_sdk_core.dylib"), "http://torn-note-server:8080", rpSecret);
var stateJson = client.enrollDevice(seed32, 365, 16, false);

// 2. Microservice guardrail: Spring Security introspects compact 271 B Bearer tokens (165k req/s)
http.addFilterBefore(new TornNoteAuthFilter("http://torn-note-server:8080", rpSecret, "acme"), Filter.class);`,
    link: "https://github.com/darshanredkar11/torn-note-cryptography/tree/main/products/passwordless-sidecar/src/sdks/java",
  },
  {
    id: "mobile",
    label: "Swift / Kotlin / Python (UniFFI)",
    badge: "torn_note_sdk.udl · Volatile Epoch Wipe",
    snippet: `# Python ctypes C-ABI (verified against libtorn_note_sdk_core):
from torn_note_sdk import TornNoteSdk
sdk = TornNoteSdk("rust/target/release/libtorn_note_sdk_core.dylib")
state = sdk.enroll_device(seed32, t_max=365, max_k=16, shake256=False)
state = sdk.advance_epoch(state)  # explicitly zeroes previous epoch secret in RAM

// Identical API exposed via TornNoteSdk.swift (iOS) and TornNoteSdk.kt (Android/JNA)`,
    link: "https://github.com/darshanredkar11/torn-note-cryptography/tree/main/products/passwordless-sidecar/src/sdks/uniffi",
  },
];

export function DeployAndSdksSection() {
  const [activeSdk, setActiveSdk] = useState(sdkTabs[0].id);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const tab = sdkTabs.find((t) => t.id === activeSdk) ?? sdkTabs[0];
  const ga = artifacts.gaReleaseV1;

  function copy(id: string, text: string) {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    }
  }

  return (
    <section className="story-simulations" id="deploy-sdks">
      <div className="story-container">
        <div className="story-section-heading">
          <div className="story-eyebrow">
            <Box size={12} style={{ display: "inline", verticalAlign: "-2px", marginRight: 5 }} />
            v{ga.version} GA · TRACK A (DEPLOY) &amp; TRACK B (SINGLE-CORE SDKs)
          </div>
          <h2>Deploy in 60 seconds. <span>Bind every platform to one Rust core.</span></h2>
          <p>
            Frozen <code>v1</code> wire contract (<code>{ga.blake3VpBytes.toLocaleString()} B</code> BLAKE3 VP &amp; <code>{ga.shake256VpBytes.toLocaleString()} B</code> SHAKE256 VP $\to$ <code>{ga.accessTokenB64uBytes} B</code> Bearer token) verified against <code>spec/v1-golden-vectors.json</code>.
          </p>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 14, marginBottom: 22 }}>
          {deployCards.map((c) => (
            <div key={c.id} className="sandbox-card" style={{ padding: 18, display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 10 }}>
              <div>
                <div className="story-eyebrow" style={{ marginBottom: 6 }}>{c.eyebrow}</div>
                <h3 style={{ margin: "0 0 6px", color: "#ebf5f1", fontSize: 16 }}>{c.title}</h3>
                <p style={{ margin: 0, fontSize: 12.5, color: "#9ec2b9", lineHeight: 1.55 }}>{c.detail}</p>
              </div>
              <div>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, padding: "8px 10px", borderRadius: 8, background: "#060e15", border: "1px solid rgba(155, 241, 212, 0.16)", marginBottom: 8 }}>
                  <code style={{ fontSize: 11, color: "#9bf1d4", overflowX: "auto", whiteSpace: "nowrap" }}>{c.cmd}</code>
                  <button
                    type="button"
                    onClick={() => copy(c.id, c.cmd)}
                    style={{ background: "transparent", border: 0, color: "#86f2d1", cursor: "pointer", flexShrink: 0 }}
                    aria-label={`Copy ${c.id} command`}
                  >
                    {copiedId === c.id ? <Check size={14} /> : <Copy size={14} />}
                  </button>
                </div>
                <a href={c.fileLink} target="_blank" rel="noreferrer" style={{ fontSize: 11.5, color: "#86f2d1", textDecoration: "none" }}>
                  Inspect {c.fileLabel} →
                </a>
              </div>
            </div>
          ))}
        </div>

        <div className="sandbox-card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 14 }}>
            <div>
              <div className="story-eyebrow">
                <Code2 size={12} style={{ display: "inline", verticalAlign: "-2px", marginRight: 5 }} />
                SINGLE AUDITED CLIENT CORE · torn-note-sdk-core (rlib + cdylib + staticlib)
              </div>
              <h3 style={{ margin: "4px 0 0", color: "#ebf5f1" }}>{tab.badge}</h3>
            </div>
            <div className="sim-tabs" style={{ margin: 0 }}>
              {sdkTabs.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setActiveSdk(t.id)}
                  className={activeSdk === t.id ? "sim-tab active" : "sim-tab"}
                >
                  {t.label}
                </button>
              ))}
            </div>
          </div>

          <pre style={{ margin: 0, padding: 14, borderRadius: 10, background: "#050b11", border: "1px solid rgba(155, 241, 212, 0.16)", color: "#d7eee7", fontSize: 12, overflowX: "auto", lineHeight: 1.55 }}>
            <code>{tab.snippet}</code>
          </pre>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginTop: 12, fontSize: 12, color: "#9ec2b9" }}>
            <span>
              <ShieldCheck size={13} style={{ display: "inline", verticalAlign: "-2px", marginRight: 5, color: "#86f2d1" }} />
              Contract frozen across <code>SEED={ga.seed}</code> · <code>OpaqueSessionToken={ga.opaqueTokenCborBytes} B</code> · <code>NextChallengeEnvelope={ga.nextChallengeCborBytes} B</code>
            </span>
            <div style={{ display: "flex", gap: 12 }}>
              <a href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/products/passwordless-sidecar/docs/WIRE_CONTRACT_V1.md" target="_blank" rel="noreferrer" style={{ color: "#86f2d1", textDecoration: "none" }}>
                <Terminal size={12} style={{ display: "inline", verticalAlign: "-2px", marginRight: 4 }} />WIRE_CONTRACT_V1.md →
              </a>
              <a href={tab.link} target="_blank" rel="noreferrer" style={{ color: "#86f2d1", textDecoration: "none" }}>
                <Layers size={12} style={{ display: "inline", verticalAlign: "-2px", marginRight: 4 }} />Browse SDK Binding →
              </a>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
