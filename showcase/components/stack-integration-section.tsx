"use client";

import { useState } from "react";
import { ArrowRight, ArrowUpRight, CheckCircle2, KeyRound, Server, Smartphone } from "lucide-react";
import artifacts from "@/lib/artifacts.json";

const stackSnippets = [
  {
    id: "spring",
    label: "Spring Boot (RFC 7662)",
    summary: "Point Spring Security Opaque Token Introspection at /v1/oauth/introspect. No custom STARK libraries or proxy header tuning required.",
    code: `spring:
  security:
    oauth2:
      resourceserver:
        opaquetoken:
          introspection-uri: https://torn-note-adapter.internal/v1/oauth/introspect
          client-id: spring-resource-server
          client-secret: \${TORN_NOTE_RP_SECRET}`,
  },
  {
    id: "keycloak",
    label: "Keycloak / Okta (RFC 8693)",
    summary: "Keep legacy OIDC parsers happy on /.well-known/jwks.json (Ed25519 OKP only), while opt-in PQC consumers read /.well-known/jwks-pqc.json (ML-DSA-65/44 AKP when configured).",
    code: `# 1. Client posts ~432 KB folded COSE VP (130-bit FRI) via POST body:
POST /v1/oauth/token  (Content-Type: application/cose)

# 2. Sidecar hands Spring / Okta / Keycloak a tiny 271 B Bearer token:
{
  "access_token": "<271 B opaque Bearer token>",
  "token_type": "Bearer",
  "expires_in": 300
}`,
  },
  {
    id: "nginx",
    label: "Edge Proxy Protection",
    summary: "COSE payloads arrive solely in POST bodies (<= 512 KiB). Any attempt to smuggle a presentation in query params, Cookies, or Authorization headers fails before touching core logic.",
    code: `// Strict Ingress Enforcement (PasswordlessAdapter.lean Gate A5):
GET  /v1/oauth/token                     -> 405 Method Not Allowed
POST /v1/oauth/token?subject_token=...   -> 400 ForbiddenQueryIngress
POST /v1/oauth/token (+ Cookie / Auth)   -> 400 ForbiddenHeaderOrCookieIngress
POST /v1/oauth/token (Body COSE VP)      -> 200 OK (real +1 OR shadow -1)`,
  },
];

export function StackIntegrationSection() {
  const adp = artifacts.passwordlessAdapter;
  const [tab, setTab] = useState(stackSnippets[0].id);
  const active = stackSnippets.find((s) => s.id === tab) ?? stackSnippets[0];

  return (
    <section className="story-protocol-suite" id="stack-integration">
      <div className="story-container">
        <div className="protocol-box">
          <div className="protocol-top-bar">
            <div>
              <div className="story-eyebrow">DROP-IN DEPLOYMENT · ZERO BACKEND REWRITES</div>
              <h2 style={{ margin: "6px 0 4px", color: "#ebf5f1", fontSize: 28, letterSpacing: "-0.02em" }}>
                How it plugs into your existing IAM stack in 3 steps
              </h2>
            </div>
            <div className="protocol-controls">
              {stackSnippets.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  className={tab === s.id ? "proof-tab-btn active" : "proof-tab-btn"}
                  onClick={() => setTab(s.id)}
                >
                  {s.label}
                </button>
              ))}
            </div>
          </div>

          <p className="protocol-sub">
            Post-quantum proofs are <strong>{adp.coseVpBytes.toLocaleString()} bytes</strong>—far too huge for standard HTTP cookies or NGINX headers. The v{adp.version} Sidecar verifies the heavy STARK at the perimeter and projects valid users into a crisp <strong>{adp.accessTokenB64uBytes}-byte</strong> Bearer token your backend already understands.
          </p>

          {/* Visual 3-Step Horizontal Flow */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12, marginTop: 18, marginBottom: 18 }}>
            <div className="protocol-detail-card" style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span className="story-eyebrow">STEP 01 · CLIENT</span>
                <Smartphone size={16} style={{ color: "#9bf1d4" }} />
              </div>
              <strong style={{ color: "#ebf5f1", fontSize: 14 }}>Mobile / Browser Client</strong>
              <small style={{ color: "#9fb5b0", fontSize: 12 }}>Submits {adp.coseVpBytes.toLocaleString()} B PQ proof cleanly in an HTTPS <code>POST</code> body.</small>
              <div style={{ marginTop: "auto", fontSize: 11, color: "#86f2d1", display: "flex", alignItems: "center", gap: 5 }}>
                <code>POST /v1/oauth/token</code> <ArrowRight size={12} />
              </div>
            </div>

            <div className="protocol-detail-card" style={{ borderColor: "rgba(134, 242, 209, 0.38)", display: "flex", flexDirection: "column", gap: 6 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span className="story-eyebrow">STEP 02 · SIDECAR SHIELD</span>
                <KeyRound size={16} style={{ color: "#86f2d1" }} />
              </div>
              <strong style={{ color: "#ebf5f1", fontSize: 14 }}>Torn Note v0.4 Sidecar</strong>
              <small style={{ color: "#9fb5b0", fontSize: 12 }}>Runs Plonky3 STARK + Klein Bottle edge routing ({adp.tokenCombinedReqSec} req/s). Bots loop on <code>σ = -1</code> with 0 DB writes.</small>
              <div style={{ marginTop: "auto", fontSize: 11, color: "#86f2d1", display: "flex", alignItems: "center", gap: 5 }}>
                <code>{adp.accessTokenB64uBytes} B (&lt;300 B) Bearer</code> <ArrowRight size={12} />
              </div>
            </div>

            <div className="protocol-detail-card" style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span className="story-eyebrow">STEP 03 · YOUR BACKEND</span>
                <Server size={16} style={{ color: "#9bf1d4" }} />
              </div>
              <strong style={{ color: "#ebf5f1", fontSize: 14 }}>Spring Boot / Keycloak / Okta</strong>
              <small style={{ color: "#9fb5b0", fontSize: 12 }}>Calls standard RFC 7662 introspection ({adp.introspectReqSec.toLocaleString()} req/s). <code>active: true</code> is strictly impossible for bots.</small>
              <div style={{ marginTop: "auto", fontSize: 11, color: "#9bf1d4", display: "flex", alignItems: "center", gap: 5 }}>
                <CheckCircle2 size={12} /> Zero legacy JWT parser crashes
              </div>
            </div>
          </div>

          <div className="protocol-detail-card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 8 }}>
              <span className="story-eyebrow">{active.label}</span>
              <a className="doc-pill" href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/products/passwordless-sidecar/docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md" target="_blank" rel="noreferrer">
                Full Integration Guide <ArrowUpRight size={12} />
              </a>
            </div>
            <p style={{ fontSize: 12.5, color: "#cfe0dc", margin: "0 0 10px" }}>{active.summary}</p>
            <pre className="proof-code-box" style={{ maxHeight: 190 }}>{active.code}</pre>
          </div>
        </div>
      </div>
    </section>
  );
}
