# Executive Security & Architecture Brief (`v0.6.0`)

**Audience:** CTOs, CISOs, VP Engineering, Security Architecture Boards  
**One-Line Summary:** Replace static credentials and brittle `401/403` WAF battles with single-use post-quantum Torn Notes and a non-orientable verifier that turns breached credentials into worthless telemetry while scaling horizontally without blockchain or heavy consensus infrastructure.

---

## 1. The Business Problem: Why Traditional Defenses Lose to AI Attacker Automation

1. **Credentials & Tokens Outlive Compromises:** Malware, infostealers, and Adversary-in-the-Middle (AiTM) proxies steal OAuth refresh tokens, cookies, and API keys that remain replayable across hosts and regions.
2. **`401/403` Responses Train Automated Bots:** Binary rejection codes act as an oracle—bots detect blocks in milliseconds, mutate headers/IPs, and iterate until they bypass WAF heuristics, forcing security teams into escalating cloud WAF bills.
3. **Global CRLs Cause Collateral Outages:** Revoking an intermediate certificate or organization root during an incident locks out thousands of healthy employees or partner integrations simultaneously.
4. **Blockchain / BFT Clusters Are Over-Engineered:** Putting authentication on Raft/Paxos/EVM chains adds multi-second tail latency, heavy ops cost, and unnecessary global serialization.

---

## 2. How Torn Note Solves It (`v0.2.0` → `v0.6.0`)

| Business Capability | Technical Foundation | Measured `--release` Evidence |
|---|---|---|
| **Eliminate Credential Replay & AiTM** | Each login/refresh burns 1 single-use **Torn Note leaf** proven inside a `Plonky3` STARK strictly bound to `(aud, nonce, TLS channel_binding)`. Stolen proofs from another session or TLS channel are useless. | `0.846 ms` prove / `1.990 ms` verify (`O(1)` `BLAKE3` folded); 1-bit `(aud, nonce, CB)` mutation fails `3/3` gates |
| **Drain AI Bot Swarms Without WAF Bloat** | **Klein Bottle Verifier ($\sigma \in \{+1, -1\}$):** Removes `401/403` & timing oracles (`p50 = 5.797 ms` vs `5.781 ms`). Legitimate users exit clean; bots slide into a stateless synthetic labyrinth. | Server state stays **`296 B`** (`0` DB writes at `51,093 req/s` across `10,000` bots) while feeding **`87,008 B`** synthetic payload to bots |
| **Drop-In IAM Integration Without Bloat** | **RFC 8693 Sidecar (`torn-note-adapter`):** Tier 1 exchanges heavy COSE VPs **only at login/refresh** for **`271 B` opaque tokens**; Tier 2 lets 99% of microservices call fast RFC 7662 introspection. | `165,729.824 req/s` introspection (`p50 = 0.003 ms`); legacy JWKS (`OKP`) strictly isolated from PQC (`AKP`) |
| **Surgical Containment Without Outages** | **Zero-CRL Surgical Leaf Decoys:** Compromised sessions/devices are poisoned at the single `LeafAddress`; healthy colleagues sharing the same root continue working normally. | **`9/9` healthy siblings** unaffected; `1,000,000` decoys evicted down to `64,128 B` active RAM |
| **Web-Scale Multi-Region Deployment** | **`torn-note-server` + Entangled Mesh:** Nodes sync via order-independent 32-byte $\Psi_t$ digests (`0 B` when identical, 1-RTT reconciliation on delta) with per-tenant isolation & Prometheus/SIEM built in. | Identical $\Psi_t$ check `291.13 us` (`0 B`); `1,000`-delta 1-RTT sync `33.901 ms`; cold replica `/readyz` hydration `50.899 ms` |

---

## 3. Quantum Readiness & Formal Assurance

Unlike first-generation ZK systems built on BN254/BabyJubjub elliptic curves (deprecated after `v0.1.0`), Torn Note's production stack is **100% curve-free in ZK (`Plonky3` `KoalaBear` `Poseidon2` + `BLAKE3`/`SHAKE256`)** and pairs classical Ed25519 with post-quantum hash/lattice signatures (`SLH-DSA-SHA2-FORS` / RFC 9964 `ML-DSA-65`).

Every core security invariant is **machine-checked in Lean 4**—providing mathematical proof rather than manual testing alone:
- **`13` verified Lean 4 modules · `102` proven theorems · `0` `sorry` placeholders · `0` custom axioms**
- **`56/56` offline Rust adversarial & regression tests passing across `8` crates**

---

## 4. Phased Enterprise Adoption Path (Zero Big-Bang Rewrites)

1. **Week 1 — Shadow Proxy Deployment:** Deploy `torn-note-server` (`v0.6.0`) behind existing TLS termination using [`DEVOPS.md`](DEVOPS.md), keeping legacy Okta/Keycloak `/.well-known/jwks.json` uninterrupted.
2. **Week 2 — Enable Prometheus & SIEM Visibility:** Point existing Grafana/Prometheus and SIEM collectors to `/metrics` and `/admin/v1/siem` using [`SRE.md`](SRE.md).
3. **Week 3+ — Migrate High-Risk Login & Treasury Step-Up:** Switch workforce SSO / treasury step-up clients to `POST /v1/oauth/token` via [`DEVELOPERS.md`](DEVELOPERS.md), keeping existing microservices unchanged on RFC 7662 introspection.
