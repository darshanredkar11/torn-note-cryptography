"use client";

import { useState } from "react";
import { ArrowUpRight, KeyRound, Lock, ShieldCheck, Terminal } from "lucide-react";
import artifacts from "@/lib/artifacts.json";

const endpointTabs = [
  {
    id: "challenge",
    method: "POST",
    path: "/v1/auth/challenge",
    rfc: "Channel-Bound Challenge",
    summary:
      "Issues a bounded single-use challenge nonce bound to (aud, tls-exporter) plus EpochWindow parameters without allocating per-attacker heap tables.",
    reqSnippet: `POST /v1/auth/challenge HTTP/1.1
Content-Type: application/json

{
  "aud": "https://idp.enterprise.example",
  "channel_binding": "4444...4444"
}`,
    resSnippet: `HTTP/1.1 200 OK
{
  "nonce": "tn4_k9V...",
  "epoch_t": 1,
  "delta": 1,
  "hash_profiles": ["BLAKE3", "SHAKE256"],
  "d_neck": 4,
  "expires_in": 300
}`,
  },
  {
    id: "token",
    method: "POST",
    path: "/v1/oauth/token",
    rfc: "RFC 8693 + Klein Edge",
    summary:
      "POST-body COSE ingress only (rejects query, Cookie, and Authorization header leaks). Valid, replayed, and forged logins ALL return HTTP 200 OK with 271 B Bearer tokens.",
    reqSnippet: `POST /v1/oauth/token HTTP/1.1
Content-Type: application/cose
X-TornNote-Audience: https://idp.enterprise.example
X-TornNote-Nonce: tn4_k9V...
X-TornNote-Channel-Binding: 4444...4444

<190,651 B binary AuthorizationVp COSE payload>`,
    resSnippet: `HTTP/1.1 200 OK
{
  "access_token": "<271 B opaque Bearer token>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 300,
  "next_challenge": "<555 B b64u envelope>"
}`,
  },
  {
    id: "introspect",
    method: "POST",
    path: "/v1/oauth/introspect",
    rfc: "RFC 7662 + RP Isolation",
    summary:
      "Spring Boot, Keycloak, Okta, or Ping resource servers validate the compact 271 B token. sigma = +1 returns active:true; sigma = -1 ALWAYS returns active:false to RPs and expands the shadow labyrinth for probing bots.",
    reqSnippet: `POST /v1/oauth/introspect HTTP/1.1
Authorization: Bearer <RP_SECRET>
Content-Type: application/x-www-form-urlencoded

token=<271 B opaque access_token>`,
    resSnippet: `HTTP/1.1 200 OK
// Honest RP + sigma = +1:
{ "active": true, "sub": "urn:torn-note:c0:...", "pqc_profile": "plonky3-blake3", "epoch_t": 1 }
// Honest RP + sigma = -1:
{ "active": false }`,
  },
  {
    id: "jwks",
    method: "GET",
    path: "/.well-known/jwks-pqc.json",
    rfc: "RFC 9964 Isolated AKP",
    summary:
      "Separates classical OKP (Ed25519) keys on /.well-known/jwks.json from opt-in RFC 9964 Algorithm Key Pair (kty: AKP, ML-DSA-65 / ML-DSA-44) keys on /.well-known/jwks-pqc.json so legacy JOSE parsers never crash.",
    reqSnippet: `GET /.well-known/jwks.json      -> OKP (Ed25519 ONLY)
GET /.well-known/jwks-pqc.json  -> AKP (ML-DSA-65 / ML-DSA-44)`,
    resSnippet: `{
  "keys": [
    { "kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "mldsa65-...", "pub": "..." },
    { "kty": "AKP", "alg": "ML-DSA-44", "use": "sig", "kid": "mldsa44-...", "pub": "..." }
  ]
}`,
  },
];

export function AdapterSection() {
  const adp = artifacts.passwordlessAdapter;
  const [tabId, setTabId] = useState(endpointTabs[1].id);
  const active = endpointTabs.find((t) => t.id === tabId) ?? endpointTabs[1];

  return (
    <section className="story-protocol-suite" id="passwordless-adapter">
      <div className="story-container">
        <div className="protocol-box">
          <div className="protocol-top-bar">
            <div>
              <div className="story-eyebrow">v{adp.version} DROP-IN IAM SIDECAR · RFC 8693 / RFC 7662 / RFC 9964</div>
              <h2 style={{ margin: "6px 0 4px", color: "#ebf5f1", fontSize: 28, letterSpacing: "-0.02em" }}>
                Post-Quantum Passwordless Adapter for Legacy Enterprise IAMs
              </h2>
            </div>
            <div className="protocol-controls">
              {endpointTabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  className={tabId === tab.id ? "proof-tab-btn active" : "proof-tab-btn"}
                  onClick={() => setTabId(tab.id)}
                >
                  {tab.method} {tab.path.split("/").pop()}
                </button>
              ))}
            </div>
          </div>

          <p className="protocol-sub">
            Absorbs <strong>{adp.coseVpBytes.toLocaleString()} B</strong> Plonky3 COSE presentations via strict POST-body ingress and projects authenticated logins into <strong>{adp.accessTokenB64uBytes} B</strong> (&lt; 300 B) opaque Bearer tokens safe for 4 KB cookies and reverse proxies—routing replays, forged STARKs, and AiTM probes seamlessly onto the Klein Bottle &sigma; = -1 shadow manifold.
          </p>

          <div className="sandbox-grid" style={{ marginTop: 18 }}>
            <div className="protocol-detail-card">
              <div className="story-eyebrow" style={{ marginBottom: 8 }}>
                {active.rfc} · <code>{active.method} {active.path}</code>
              </div>
              <p style={{ fontSize: 13, color: "#cfe0dc", marginTop: 0 }}>{active.summary}</p>
              <div style={{ display: "grid", gap: 10 }}>
                <pre className="proof-code-box" style={{ maxHeight: 160 }}>{active.reqSnippet}</pre>
                <pre className="proof-code-box" style={{ maxHeight: 160 }}>{active.resSnippet}</pre>
              </div>
            </div>

            <div className="protocol-detail-card">
              <div className="story-eyebrow" style={{ marginBottom: 10 }}>VERIFIED GATES A1–A4 METRICS (SEED={adp.seed})</div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                <div style={{ padding: "10px 12px", borderRadius: 10, background: "rgba(7,13,19,0.8)", border: "1px solid rgba(178,214,207,0.14)" }}>
                  <div style={{ fontSize: 10, color: "#8ba19c", textTransform: "uppercase" }}>
                    <Lock size={11} style={{ display: "inline", marginRight: 4, verticalAlign: "-1px" }} />
                    Header-Safe Token Size
                  </div>
                  <strong style={{ color: "#9bf1d4", fontSize: 15 }}>{adp.accessTokenB64uBytes} B (&lt; 300 B)</strong>
                  <div style={{ fontSize: 11, color: "#8ba19c" }}>Shrinks {adp.coseVpBytes.toLocaleString()} B COSE VP</div>
                </div>
                <div style={{ padding: "10px 12px", borderRadius: 10, background: "rgba(7,13,19,0.8)", border: "1px solid rgba(178,214,207,0.14)" }}>
                  <div style={{ fontSize: 10, color: "#8ba19c", textTransform: "uppercase" }}>
                    <ShieldCheck size={11} style={{ display: "inline", marginRight: 4, verticalAlign: "-1px" }} />
                    Token Exchange Symmetry
                  </div>
                  <strong style={{ color: "#9bf1d4", fontSize: 15 }}>{adp.tokenCombinedReqSec.toLocaleString()} req/s</strong>
                  <div style={{ fontSize: 11, color: "#8ba19c" }}>+1 p50 {adp.tokenRealP50Ms}ms vs -1 {adp.tokenShadowP50Ms}ms</div>
                </div>
                <div style={{ padding: "10px 12px", borderRadius: 10, background: "rgba(7,13,19,0.8)", border: "1px solid rgba(178,214,207,0.14)" }}>
                  <div style={{ fontSize: 10, color: "#8ba19c", textTransform: "uppercase" }}>
                    <KeyRound size={11} style={{ display: "inline", marginRight: 4, verticalAlign: "-1px" }} />
                    RFC 7662 Introspection
                  </div>
                  <strong style={{ color: "#9bf1d4", fontSize: 15 }}>{adp.introspectReqSec.toLocaleString()} req/s</strong>
                  <div style={{ fontSize: 11, color: "#8ba19c" }}>+1 p50 {adp.introspectRealP50Ms}ms · -1 ALWAYS false</div>
                </div>
                <div style={{ padding: "10px 12px", borderRadius: 10, background: "rgba(7,13,19,0.8)", border: "1px solid rgba(178,214,207,0.14)" }}>
                  <div style={{ fontSize: 10, color: "#8ba19c", textTransform: "uppercase" }}>
                    <Terminal size={11} style={{ display: "inline", marginRight: 4, verticalAlign: "-1px" }} />
                    Shadow -1 Allocation Delta
                  </div>
                  <strong style={{ color: "#9bf1d4", fontSize: 15 }}>{adp.shadowNullifierDelta} writes · {adp.shadowSessionDelta} sessions</strong>
                  <div style={{ fontSize: 11, color: "#8ba19c" }}>Strict O(1) RAM &amp; RFC 9964 AKP isolation</div>
                </div>
              </div>

              <div style={{ marginTop: 10, padding: "10px 12px", borderRadius: 10, background: "rgba(7,13,19,0.8)", border: "1px solid rgba(155,241,212,0.18)", fontSize: 11, color: "#cfe0dc" }}>
                <strong style={{ color: "#9bf1d4" }}>Gate A5 Verified (Lean 4 · PasswordlessAdapter.lean):</strong>{" "}
                <code>no_401_403_oracle_on_token_exchange</code> · <code>shadow_token_never_active_on_honest_introspect</code> · <code>header_and_query_ingress_never_mutates_registry</code> · <code>jwks_pqc_isolation_preserves_legacy_parser</code> (<code>0 sorry</code>, <code>0</code> custom axioms)
              </div>
              <div className="sim-cmd-bar" style={{ marginTop: 12 }}>
                $ cd rust &amp;&amp; SEED={adp.seed} cargo run --offline --release --example adapter_bench
              </div>
              <div className="doc-pills" style={{ marginTop: 10 }}>
                <a
                  className="doc-pill"
                  href="https://github.com/darshanredkar11/torn-note-cryptography/blob/main/products/passwordless-sidecar/docs/POST_QUANTUM_PASSWORDLESS_ADAPTER.md"
                  target="_blank"
                  rel="noreferrer"
                >
                  Passwordless Adapter Spec &amp; Benchmarks <ArrowUpRight size={13} />
                </a>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
