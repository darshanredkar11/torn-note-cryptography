# Torn Note: Business Architecture, Enterprise Use Cases & Deployment Blueprint

**Audience:** Security Architects, Payments & Tokenization Engineering Leads, Enterprise Risk & Compliance Teams  
**Backed By:** Verified [Lean 4 Formalization](../../lean/README.md), [Rust Chain-of-Trust Workspace](../../rust/README.md), [Java V1 WebAuthn Wallet](../../implementations/java/business-identity-wallet/README.md), and [Mathematical Operability Reference](MATHEMATICAL_OPERABILITY_REFERENCE.md)

---

## 1. Executive Overview: The Core Thesis

Modern digital finance, B2B treasury operations, and verifiable credential platforms are trapped between two structurally flawed architectures:

1. **Centralized IAM, Token Vaults & Mutable Databases:** A single database administrator, compromised runtime process, leaked OAuth bearer token, or breached HSM API gateway holds ambient authority to mint unbounded claims, alter payout destinations, or bypass spend limits. Once an endpoint or runtime key is exfiltrated, containment fails until retrospective audits detect missing funds.
2. **Public or Permissioned Blockchains (EVM L1/L2, Hyperledger Fabric/Indy):** Solve unauthorized minting and double-spending, but impose heavy operational overhead: global transaction ordering, replicated smart-contract VM execution across every node, volatile gas/fee markets, complex node lifecycle governance, and rigid on-chain visibility that conflicts with commercial confidentiality and GDPR data minimization.

### How Torn Note Resolves the Tradeoff

Stripped to fundamentals, a high-integrity tokenization or delegated authorization platform needs only **two distributed properties**:
1. **Verifiable Supply, Delegation & Revocation Rules:** Nobody can mint unlogged batches or exceed authorized quotas without immediate cryptographic detection.
2. **Linearizable Double-Spend Immunity:** Each pre-issued authorization object or token leaf can be consumed at most once, even under concurrent network retries or coordinator tampering.

Everything else—global smart-contract execution, all-to-all state replication, and mempool auctions—is architectural overhead. Torn Note separates those two concerns cleanly:

- **Plane A — Witnessed Chain of Trust (`torn-note-trust-log`):** Immutable delegation certificates, quota-bounded batch manifests, revocations, and periodic audit roots live in an append-only transparency log (`RFC 6962` / `C2SP tlog-tiles` + `IETF SCITT RFC 9942 / 9943`). Independent witnesses enforce $2k > n + f$ Byzantine anti-equivocation without block mining or global VM execution.
- **Plane B — Multi-Device Zero-Utility Custody & Sharded Nullifier Mesh (`torn-note-nullifier-registry`):** Each spend requires 3-of-3 separated custody (`master` + single-use leaf keys $A_i, B_i$) bound canonically to the authoritative transaction snapshot, plus a single atomic `INSERT IF NOT EXISTS` (`commitCount <= 1`) on the deterministic shard $\text{shard\_id} = \text{u32\_be}(\eta[0..4]) \bmod M$.

### Diagram 1: End-to-End 4-Tier Platform Architecture

```mermaid
flowchart TB
    subgraph T0["Tier 0: Root Governance"]
        HSM["Offline Root Anchor HSM / M-of-N"]
    end

    subgraph T1["Tier 1 & Transparency Plane (RFC 9942 / 9943)"]
        ISS["Delegated Issuer (Quota-Bounded)"]
        TL["Witnessed TrustLog Service (RFC 9943 Policy)"]
        WP["Independent Witness Pool (2k > n + f)"]
        CDN["Immutable C2SP Merkle Tiles (CDN / S3)"]
    end

    subgraph T3["Tier 3: Multi-Device User Custody"]
        DM["Device 1: Master Identity Factor (WebAuthn / HSM)"]
        DA["Device 2: Leaf Factor A_i (Single-Use Key)"]
        DB["Device 3: Leaf Factor B_i (Single-Use Key)"]
    end

    subgraph RP["Execution & Linearizable Spend Plane"]
        V["Stateless Verifier / Relying Party (OpenID4VP)"]
        NR["Deterministic Sharded Nullifier Registry (M Shards)"]
    end

    HSM -->|"DelegationCert & RevocationEvent"| TL
    ISS -->|"BatchManifest (note_count, merkle_root, seq)"| TL
    TL <-->|"POST /add-checkpoint (Consistency Proof)"| WP
    TL -->|"Static Tiles"| CDN
    TL -->|"RFC 9942 COSE Receipt (vds=395, vdp=396)"| ISS
    ISS -->|"Split Leaf Allocation"| DM
    ISS -->|"Split Leaf Allocation"| DA
    ISS -->|"Split Leaf Allocation"| DB
    DM & DA & DB -->|"AuthorizationVp (application/vp+cose)"| V
    CDN -.->|"Offline Inclusion & Tile Audit"| V
    V -->|"Route shard_id = u32_be(eta[0..4]) mod M"| NR
    NR -->|"Periodic SpendBatchAnchor"| TL
```

---

## 2. Real-World Problems Solved (Deep-Dive Breakdown)

### Problem 1: AI-Accelerated Endpoint Compromise & Session/API Key Theft

- **Status Quo Failure:** Conventional enterprise authorization equates possessing an authenticated session cookie, OAuth bearer token, or service API key with open-ended transaction authority. Neither classical computing nor AI breaks Ed25519/P-256 discrete logarithms directly, **but AI dramatically accelerates automated exploit generation, endpoint malware synthesis, runtime memory scraping, and credential harvesting**. Once an attacker captures a hot key or session token, they can authorize arbitrary future transactions until TTL expiration or manual revocation.
- **Real-World Attack / Cost Scenario:** A treasury orchestrator or cloud API microservice suffers a memory-disclosure vulnerability; an automated payload exfiltrates the hot Ed25519/ECDSA signing key and signs a fraudulent \$4.2M wire change before SOC alerting fires.
- **How Torn Note Solves It:**
  - **Zero-Utility Partial Capture:** Authority requires `master` plus single-use leaf keys $A_i$ and $B_i$ residing across separate devices/hosts. Scraping one host yields at most a strict subset (`strict_subset_insufficiency`), carrying **zero** spend utility.
  - **Post-Spend Key Death & Single-Signature Immunity:** Because $(sk_{A,i}, sk_{B,i})$ sign at most one transaction and are permanently invalidated once `commitCount(spendKey) = 1` (`reachable_store_invariant`), scraping memory *during* or *after* a transaction yields spent keys with zero replay or future spend value, and prevents cross-transaction ECDSA nonce-leakage attacks.
  - **Out-of-Inventory Rejection:** Even if an attacker compromises `master` and generates rogue keypairs $(sk'_A, sk'_B)$, the verifier rejects any keypair not committed inside the issuer-signed Merkle root (`no_out_of_inventory_fabrication`).

```mermaid
sequenceDiagram
    participant Att as "Compromised Runtime (Hot Master Key)"
    participant HostA as "Separate Host (Half A_i)"
    participant HostB as "Hardware Enclave (Half B_i)"
    participant Ver as "Torn Note Verifier"

    Note over Att: Malware scrapes master key & invents rogue (A', B')
    Att->>Ver: "Attempt forged tx with stolen master + rogue (A', B')"
    Ver->>Ver: "Check Merkle inclusion against pinned root R"
    Ver-->>Att: "REJECT (note-not-in-inventory; 0 spend utility)"

    Note over HostA,HostB: Legitimate flow spends note i cleanly
    HostA->>Ver: "Partial sig A_i"
    HostB->>Ver: "Partial sig B_i"
    Ver->>Ver: "Verify 3-of-3 + consume note i (commitCount = 1)"
    Att->>Ver: "Replay scraped (sk_A_i, sk_B_i) after spend"
    Ver-->>Att: "REJECT (DoubleSpendConflict / already consumed)"
```

---

### Problem 2: High-Overhead Tokenization & Digital Asset Issuance

- **Status Quo Failure:** Banks, fintechs, loyalty networks, and RWA platforms adopting Hyperledger Fabric, Hyperledger Besu, or EVM chains for closed/federated assets pay for global ordered blocks, smart-contract state storage on every validator, cross-org peer endorsement bottlenecks, and gas management—even when 99% of operations are simple single-owner transfers or voucher redemptions.
- **Real-World Attack / Cost Scenario:** A regional payment clearinghouse issuing high-frequency merchant settlement vouchers experiences throughput bottlenecks and validator ops costs on a permissioned chain while still needing strict proof against silent duplicate minting by regional issuers.
- **How Torn Note Solves It:**
  - **Log-Backed Supply Integrity:** `BatchManifest` entries are invalid unless backed by an RFC 9942 COSE Receipt proving admission to the witnessed `TrustLog` under RFC 9943 quota checks.
  - **$O(1)$-Shard Double-Spend Prevention:** Consuming a token routes directly to one deterministic shard (`u32_be(eta[0..4]) % M`), requiring zero global consensus across unrelated tokens.
  - **Measured Cryptographic Baseline:** On OpenJDK 21, Torn Note's 3-of-3 verification plus dual Merkle membership checks adds only **37.62 µs/op (+1.43%)** over conventional 3-of-3 Ed25519 (`2,677.51 µs/op` vs `2,639.89 µs/op`).

```mermaid
flowchart LR
    M1["BatchManifest (Merkle Root R, N notes)"] -->|"RFC 9943 Quota Check"| LOG["Witnessed TrustLog (RFC 9942 COSE Receipt)"]
    LOG -->|"O(log N) Offline Inclusion Proof"| WALLET["Edge / Mobile Wallet"]
    WALLET -->|"Present Token eta_i"| SHARD0["Nullifier Shard 0 (INSERT IF NOT EXISTS)"]
    WALLET -.->|"Other etas hash elsewhere"| SHARDK["Nullifier Shard M-1"]
    SHARD0 -->|"SpendReceipt"| WALLET
    SHARD0 -->|"Epoch Root SpendBatchAnchor"| LOG
```

---

### Problem 3: Enterprise Treasury, B2B Payments & Delegated Spend Governance

- **Status Quo Failure:** Multi-subsidiary enterprises delegate payment authority via centralized treasury RBAC or coarse API credentials. A compromised regional ERP server or malicious payment coordinator can either alter beneficiary IBANs between approval and dispatch ("man-in-the-coordinator") or exceed quarterly treasury caps before batch reconciliation catches the discrepancy.
- **Real-World Attack / Cost Scenario:** A compromised ERP middleware intercepts a human-approved \$850,000 invoice (`XX-4821`), mutates the beneficiary account to `XX-9999`, or replays a subsidiary approval credential across 15 unbudgeted batches.
- **How Torn Note Solves It:**
  - **Preventive Quota Caps:** Tier 0 Root HSM signs a `DelegationCert` hard-coding `max_note_count`, `max_batches`, `asset_scope`, `valid_until_ms`, and `revocation_epoch`. Both `TrustLog` (`RegistrationPolicy`) and edge verifiers (`batch_seq < max_batches`) block over-issuance upfront (`delegation_quota_invariant`).
  - **No Blind Signing & Canonical Digest Pinning:** `TransactionEnvelopeV1` and `NoteAuthorizationEnvelopeV1` serialize authoritative fields in deterministic big-endian length-prefixed layout (`H_tx`, `D_note`). Separated approver devices (`master`, $A_i$, $B_i$) independently verify the canonical destination/amount before signing `boundAuthorizationDigest`, and `AuthorizationVerifier` reconstructs `TransactionEnvelopeV1` from server state so any mutated field invalidates the signatures (`exact_action_binding_legacy`).

```mermaid
sequenceDiagram
    participant Root as "Parent Treasury HSM (Tier 0)"
    participant Sub as "Subsidiary Issuer (Tier 1)"
    participant ERP as "Potentially Compromised ERP"
    participant App as "Approver Devices (master + A_i + B_i)"
    participant Gate as "Bank / Payout Execution Gate"

    Root->>Sub: "DelegationCert (max_batches=4, max_notes=50, scope=INR)"
    Sub->>Gate: "BatchManifest logged with RFC 9942 Receipt"
    ERP->>App: "Propose TransactionEnvelopeV1 (amount=850000, acct=XX-4821)"
    App->>App: "Each device independently verifies D_note == D_tx & signs D_bound"
    App-->>ERP: "Signatures (M, A_i, B_i)"
    Note over ERP: If ERP mutates acct to XX-9999 before dispatch:
    ERP->>Gate: "Submit altered payload + valid sigs"
    Gate->>Gate: "Recompute H_tx from authoritative DB snapshot -> Digest Mismatch"
    Gate-->>ERP: "REJECT (note-authorization-signature-invalid)"
```

---

### Problem 4: Privacy-Preserving & Offline-Capable Digital Identity / Wallet Authorization (EUDI / W3C VCDM 2.0)

- **Status Quo Failure:** Standard OIDC/OAuth bearer flows notify the identity issuer ("phone home") on every relying-party login, creating a surveillance log of user activity, while naive offline credentials either enable unlimited copying/replay or leak persistent static public keys that correlate users across verifiers.
- **Real-World Attack / Cost Scenario:** A holder presents a corporate travel voucher or age/license entitlement at multiple merchants offline or across federated relying parties; naive presentations allow double-spending an entitlement or let colluding merchants track the user via a static credential ID.
- **How Torn Note Solves It:**
  - **Zero Phone-Home Verification:** Verifiers validate `DelegationVc` (`application/vc+cose`), `BatchManifestVc` (`application/vc+cose`), and embedded RFC 9942 `TransparencyLogReceipt`s offline using only the pinned Root public key, Log public key, and $2k > n + f$ Witness Policy (`verify_and_spend_vp`), subject to a bounded checkpoint freshness window (`max_checkpoint_age_ms`).
  - **Unlinkable ZK Nullifier Mode (`TornNote.circom`):** Using Poseidon + BabyJubjub (`16,671` non-linear constraints), the holder proves membership in `merkle_root` without revealing `noteId` or `(X, Z_A, Z_B)`, emitting only a `batch_id`-scoped nullifier $\eta$ (`nullifier_independent_of_transaction`).
  - **OpenID4VP Replay Binding:** `AuthorizationVp` (`application/vp+cose`) binds `nonce` and `aud` under the holder's `did:key` `COSE_Sign1` signature, blocking cross-verifier presentation replay (`ChallengeMismatch`).

```mermaid
flowchart TB
    W["User Wallet (Mobile Secure Element)"] -->|"Presents AuthorizationVp (nonce, aud)"| RP["Relying Party / Merchant Verifier"]
    subgraph Offline["Stateless Local Checks (Zero Issuer Call)"]
        C1["1. Check OpenID4VP nonce & aud + holder COSE_Sign1"]
        C2["2. Verify DelegationVc -> BatchManifestVc key chain"]
        C3["3. Verify 2x RFC 9942 Receipts (2k > n + f & Freshness)"]
        C4["4. Check RevocationView (min_epoch, cert, delegate, batch)"]
        C5["5. Verify Inner Torn Note Merkle Proof / ZK Proof"]
    end
    RP --> C1 --> C2 --> C3 --> C4 --> C5
    C5 -->|"Atomic Commit eta"| S["Deterministic Nullifier Shard"]
    S -->|"Signed SpendReceipt"| RP
```

---

### Problem 5: Cross-Organization Auditability Without Shared Mutable Databases

- **Status Quo Failure:** Bilateral reconciliation across banks, clearinghouses, and regulators traditionally relies on nightly SFTP CSV dumps or a shared mutable SQL database—creating disputes over timestamps, silent backdating, and expensive audit pipelines.
- **Real-World Attack / Cost Scenario:** After an operational outage, two financial institutions disagree on whether a batch manifest was issued before a key revocation or whether all spent nullifiers in an epoch were accounted for.
- **How Torn Note Solves It:**
  - **Immutable C2SP Tiles:** Every `DelegationCert`, `RevocationEvent`, `BatchManifest`, and `SpendBatchAnchor` is committed to an append-only `LogCRHF` Merkle tree (`0x00` / `0x01`) served as static 256-entry C2SP `tlog-tiles` over standard object storage/CDNs.
  - **Cryptographic Non-Equivocation:** Independent witnesses run `POST /add-checkpoint` with RFC 9942/6962 `SUBPROOF` consistency proofs; any rollback or split-view fork triggers an immediate `409 Conflict`.
  - **Epoch Spend Auditing:** Each nullifier shard periodically anchors `SpendBatchAnchor(shard_id, epoch, nullifier_root)` back into `TrustLog`, allowing external auditors to verify total issuance (`sum(note_count)`) and total settled spends from static CDN tiles without read access to live operational databases.

```mermaid
flowchart LR
    S0["Shard 0 Epoch N"] -->|"tlog_root(unanchored etas)"| ANCHOR["SpendBatchAnchor"]
    S1["Shard 1 Epoch N"] -->|"tlog_root(unanchored etas)"| ANCHOR
    ANCHOR -->|"append_with_witnesses"| TL["TrustLog"]
    TL -->|"Static Tiles (/tile/0/000)"| CDN["CDN / Object Store"]
    CDN -->|"Consistency & Inclusion Proofs"| AUD["Regulator / External Auditor"]
    TL <-->|"Witness Co-Signing (2k > n + f)"| WIT["Multi-Org Witnesses"]
```

---

## 3. Architectural & Economic Comparison

| Dimension | **Torn Note (Chain of Trust + Shards)** | **Public L1 / L2 Blockchains** | **Permissioned Chains (Fabric / Besu)** | **Centralized IAM / KMS / Token Vault** |
|---|---|---|---|---|
| **Consensus Scope** | Two planes: lightweight $2k > n + f$ log checkpoints + $O(1)$ per-shard nullifiers | Global total ordering across all world state | Ordering service + multi-org endorsement across channel | Single primary database / KMS control plane |
| **Issuance Verification** | **Offline $O(\log N)$** RFC 9942 receipt + witness quorum check | Query full/light RPC node or sync headers | Query peer ledger state | Online call to central auth/policy server |
| **Horizontal Scaling** | Stateless edge verifiers + linear shard scaling across $M$ independent shards | Limited by block gas limit / sequencer bottleneck | Limited by ordering service & MVCC conflicts | Vertical DB scaling / cross-region lock contention |
| **Operational TCO** | Static CDN/S3 Merkle tiles + stateless verifiers + scoped Raft shards | Gas fees + archive/RPC node clusters | Complex MSPs, chaincode lifecycle, peer clusters | Low crypto infra, high breach/insurance liability |
| **Host / Endpoint Breach Blast Radius** | **Zero spendable utility** under $<3$ factor compromise; spent keys dead | Total drain of hot EOA / single-key wallet | Total drain if client MSP cert compromised | Full ambient session/API abuse within TTL |
| **Compromised Issuer Blast Radius** | Hard-capped by `DelegationCert` (`max_batches * max_note_count`) + public log | Unbounded unless smart contract enforces cap | Bounded only by chaincode logic | Silent unbounded database minting possible |
| **Privacy Model** | Hash-only public logs (`LogCRHF`) + optional Circom ZK unlinkability | Public addresses/graph by default | Channel isolation; plaintext inside channel | Relying-party / issuer tracking via phone-home |

### Diagram 2: Breach Blast-Radius Containment Comparison

```mermaid
flowchart TB
    subgraph TRAD["Traditional Single-Key / Centralized IAM"]
        B1["Attacker compromises 1 runtime host or hot API key"] -->|"Full ambient authority"| D1["Unbounded minting, destination mutation, or vault drain"]
    end

    subgraph TORN["Torn Note Zero-Utility Architecture"]
        B2["Attacker compromises runtime host (master key)"] -->|"Lacks Half A_i & Half B_i"| R2["REJECTED: strict_subset_insufficiency"]
        B3["Attacker generates rogue (A', B') keys"] -->|"Missing from issuer root R"| R3["REJECTED: no_out_of_inventory_fabrication"]
        B4["Attacker compromises Tier 1 Delegated Issuer"] -->|"Blocked by RFC 9943 + batch_seq"| R4["BOUNDED: cannot exceed max_batches * max_notes or hide minting"]
        B5["Attacker compromises 1 of 4 witnesses (f=1)"] -->|"2*3 > 4 + 1 quorum holds"| R5["CONTAINED: 409 Conflict blocks split-view checkpoint"]
    end
```

---

## 4. End-to-End Operational Lifecycle (Business & Technical Flows)

### Diagram 3: Tier 0/1 Issuance, RFC 9943 Admission & Witnessed VCDM Receipting

```mermaid
sequenceDiagram
    participant HSM as "Tier 0 Root Anchor HSM"
    participant Iss as "Tier 1 Delegated Issuer"
    participant TL as "TrustLog (RFC 9943 Policy)"
    participant Wit as "Witness Quorum (2k > n + f)"
    participant H as "Holder Multi-Device Wallet"

    HSM->>TL: "POST /entries (DelegationCert: max_notes, max_batches, epoch)"
    TL->>TL: "Verify Root sig + active epoch + quotas"
    TL->>Wit: "POST /add-checkpoint (Consistency Proof)"
    Wit-->>TL: "k Ed25519 Co-Signatures (2k > n + f)"
    TL-->>HSM: "RFC 9942 COSE Receipt (vds=395, vdp=396)"
    HSM->>Iss: "Deliver DelegationVc (application/vc+cose + Receipt)"

    Iss->>Iss: "Pre-issue N note keypairs (A_i, B_i); build padded 0x00/0x01 Merkle Root R"
    Iss->>TL: "POST /entries (BatchManifest: batch_id, batch_seq, note_count, R)"
    TL->>TL: "Enforce cert active, note_count <= max, seq == issued_batches"
    TL->>Wit: "POST /add-checkpoint (Consistency Proof)"
    Wit-->>TL: "k Ed25519 Co-Signatures"
    TL-->>Iss: "RFC 9942 COSE Receipt"
    Iss->>H: "Provision BatchManifestVc + split leaves (master, A_i, B_i across devices)"
```

### Diagram 4: Multi-Device Authorization, OpenID4VP Verification & Sharded Settlement

```mermaid
sequenceDiagram
    participant H1 as "Device 1 (Master / Holder)"
    participant H2 as "Device 2 (Factor A_i)"
    participant H3 as "Device 3 (Factor B_i)"
    participant V as "Relying Party / Verifier"
    participant NR as "Nullifier Shard (route_shard(eta))"
    participant TL as "TrustLog (Audit Anchor)"

    V-->>H1: "OpenID4VP Challenge (nonce, expected_aud, canonical tx)"
    H1 & H2 & H3->>H1: "Independently verify tx fields (no blind signing) & sign tx_digest / proof"
    H1->>V: "AuthorizationVp (application/vp+cose: DelegationVc, BatchManifestVc, InnerProof, nonce, aud)"

    V->>V: "1. Verify VP signature, nonce, aud"
    V->>V: "2. Verify DelegationVc -> BatchManifestVc key chain"
    V->>V: "3. Verify 2x RFC 9942 Receipts (2k > n + f) & freshness"
    V->>V: "4. Check RevocationView (min_epoch, cert, delegate, batch)"
    V->>V: "5. Verify Torn Note Merkle inclusion / ZK proof against BatchManifestVc.merkle_root"

    V->>NR: "POST /spend (eta, tx_digest, batch_id) to shard u32_be(eta[0..4]) mod M"
    alt "Unseen eta"
        NR-->>V: "200 OK: Signed SpendReceipt (commit_count = 1)"
    else "Identical retry (same tx_digest & batch_id)"
        NR-->>V: "200 OK: Original SpendReceipt (idempotent)"
    else "Conflicting tx_digest"
        NR-->>V: "409 Conflict: DoubleSpendConflict"
    end

    NR->>TL: "Periodic anchor_spend_batch(shard_id) -> SpendBatchAnchor(epoch, nullifier_root)"
```

---

## 5. Deployment Topologies & Horizontal Scaling Blueprint

### Diagram 5: Cloud / Multi-Org Hybrid Production Topology

```mermaid
flowchart TB
    subgraph AirGapped["Air-Gapped Governance Zone"]
        RHSM["Root HSM Cluster (Tier 0 Keys)"]
    end

    subgraph MultiOrgWitness["Federated Witness Network (Org A, B, C, D)"]
        W0["Witness 0 (Org A)"]
        W1["Witness 1 (Org B)"]
        W2["Witness 2 (Org C)"]
        W3["Witness 3 (Org D)"]
    end

    subgraph LogPlane["Transparency Log & Static Edge Distribution"]
        TLNode["TrustLog Writer (RFC 9943 Admission)"]
        Obj["Immutable Tile Object Store (C2SP tlog-tiles)"]
        CDNEdge["Global CDN Cache"]
    end

    subgraph VerifierTier["Horizontally Autoscaled Verifier Fleet"]
        V1["Verifier Pod 1 (Stateless OpenID4VP)"]
        V2["Verifier Pod 2 (Stateless OpenID4VP)"]
    end

    subgraph ShardMesh["Deterministic Sharded Nullifier Clusters (Raft / Postgres)"]
        S0["Shard 0 Consensus Group (etas hash mod M = 0)"]
        S1["Shard 1 Consensus Group (etas hash mod M = 1)"]
        SM["Shard M-1 Consensus Group (etas hash mod M = M-1)"]
    end

    RHSM -->|"Signed Delegations & Revocations"| TLNode
    TLNode <-->|"POST /add-checkpoint"| W0 & W1 & W2 & W3
    TLNode --> Obj --> CDNEdge
    CDNEdge -.->|"Cached Tiles & Latest Checkpoints"| V1 & V2
    V1 & V2 -->|"Shard Route"| S0 & S1 & SM
    S0 & S1 & SM -->|"Periodic SpendBatchAnchor"| TLNode
```

### Engineering & Sizing Guidance

*(Note: While single-node cryptographic timings in Section 6 of the Whitepaper are empirically measured, the distributed multi-region operational parameters below represent architectural sizing guidance rather than measured WAN benchmarks.)*

1. **Witness Quorum Sizing ($2k > n + f$):**
   - For standard enterprise BFT fault tolerance $f = 1$, deploy **$n = 4$** independent witnesses across separate cloud accounts or legal organizations with threshold **$k = 3$** ($2 \cdot 3 = 6 > 4 + 1 = 5$).
   - Avoid $n = 3, k = 2$ whenever $f \ge 1$ Byzantine witness is possible (`two_k_gt_n_insufficient_with_one_byzantine`). For $f = 2$, use $n = 7, k = 5$ ($2 \cdot 5 = 10 > 7 + 2 = 9$).
2. **Nullifier Shard Count ($M$):**
   - Because `route_shard` distributes nullifiers uniformly via SHA-256 / Poseidon leading bytes (`u32::from_be_bytes(eta[0..4]) % M`), each shard processes roughly $1/M$ of total spend TPS with zero cross-shard locking.
   - Start with $M = 16$ or $M = 64$ logical shards mapped onto small Raft/PostgreSQL consensus groups (following `BoundAuthorizationStore` single-transaction `VERIFYING -> CONSUMED` + outbox semantics). Expanding $M$ at an epoch boundary leaves older spent sets immutable and auditable via `SpendBatchAnchor`.
3. **Checkpoint Freshness Window (`max_checkpoint_age_ms`):**
   - Tune `max_checkpoint_age_ms` to match enterprise revocation SLAs (e.g., `60_000 ms` for online API gates, `300_000 ms` to `900_000 ms` for intermittent mobile edge verifiers) so compromised delegations cannot be spent on stale witnessed checkpoints.
4. **Root HSM & Key Rotation:**
   - Keep Tier 0 Root keys offline or air-gapped (`FIPS 140-3 Level 3+` HSM). Rotate compromised or expiring Tier 1 issuers by appending a `RevocationEvent` at `revocation_epoch` and issuing a replacement `DelegationCert` at `revocation_epoch + 1`.

---

## 6. Compliance, Governance & Risk Mitigation Matrix

| Regulatory / Security Framework | Concrete Torn Note Control | Verifiable Artifact / Enforcement Mechanism |
|---|---|---|
| **FIPS 140-3 & Post-Quantum Agility** | Parameterized signature abstraction (`CryptoSpec` + `SignatureSuite::HybridPq`); zero-curve Goldilocks STARK; separated key roles | Classical Ed25519 / ECDSA P-256 plus `v0.2.0` hybrid **Ed25519 + SLH-DSA-SHA2-FORS** and curve-free `torn-note-zk-stark` |
| **eIDAS 2.0 / EUDI Wallet & W3C VCDM 2.0** | Standard credential & presentation envelopes; OpenID4VP `nonce` and `aud` binding; offline verification | `application/vc+cose` (`DelegationVc`, `BatchManifestVc`), `application/vp+cose` (`AuthorizationVp`), `did:key:z6Mk...` in [`rust/vc-envelope/`](../../rust/vc-envelope/) |
| **SOC 2 Type II / ISO 27001 Access & Change Control** | Separation of duties (`master` vs `A_i` vs `B_i`); `VelocityPolicyConfig` burst caps; tripwire decoys; immutable audit log | `DelegationCert` caps, `RFC 9943` velocity + admission enforcement, `BlindRelay` ("no blind signing"), and `TransactionEnvelopeV1` trails |
| **GDPR Data Minimization & Confidentiality** | Zero PII in public transparency logs; hash-only commitments and optional ZK nullifiers | `LogCRHF` hashes deterministic CBOR statements; `torn-note-zk-stark` hides `noteId`, keys, tripwire bits, and payload |
| **Financial Double-Spend, Crash Safety & Idempotency** | Linearizable per-shard consumption backed by `ShardWal`, plus stable tenant-scoped payout idempotency keys | `NullifierShard::commit` (`commit_count <= 1`), `ShardWal` (`TNWL` + SHA-256 + `sync_data()`), `BoundAuthorizationStore`, and `TransactionEnvelopeV1.idempotencyKey()` (`tn1_...`) |

---

## 7. Phased Adoption & Go-To-Market Roadmap

Enterprises do not need a "rip-and-replace" ledger migration to capture Torn Note's security guarantees:

### Phase A: High-Value Internal API & Treasury Authorization Guard (Drop-In Sidecar)
- **Target Use Case:** Beneficiary bank changes, large treasury disbursements, cloud root-account actions, and production deployment approvals.
- **Architecture:** Deploy [`java/business-identity-wallet`](../../implementations/java/business-identity-wallet/README.md) (`TransactionEnvelopeV1` + WebAuthn `BoundAuthorizationStore`) or a stateless Torn Note verification gate in front of existing payment orchestrators (such as the planned Hyperswitch integration).
- **Value Delivered:** Immediate 3-of-3 split-custody protection, no blind signing across approver devices, and exact action binding with ~1.4% cryptographic latency delta over standard 3-of-3 Ed25519.

### Phase B: Multi-Party B2B Voucher & Delegated Settlement Network
- **Target Use Case:** Subsidiary spend budgets, trade finance instruments, supply-chain disbursements, and closed-loop B2B settlement tokens.
- **Architecture:** Stand up [`torn-note-trust-log`](../../rust/trust-log/) with a $4$-witness ($k=3, f=1$) policy and [`torn-note-nullifier-registry`](../../rust/nullifier-registry/), issuing W3C VCDM 2.0 [`DelegationVc` & `BatchManifestVc`](../../rust/vc-envelope/) credentials to partners.
- **Value Delivered:** Hard preventive supply caps (`delegation_quota_invariant`), instant partner verification without central RPC bottlenecks, and cryptographic non-repudiation across organizations.

### Phase C: Federated Cross-Institution Tokenization Mesh (With Optional ZK Privacy)
- **Target Use Case:** Multi-bank tokenized deposits, cross-border merchant vouchers, or eIDAS-aligned offline entitlement wallets requiring unlinkability.
- **Architecture:** Federate witness operators across independent institutions, shard nullifier consensus clusters horizontally with `ShardWal` persistence, serve static C2SP `tlog-tiles` over public CDNs, require `SignatureSuite::HybridPq` (`Ed25519 + SLH-DSA-SHA2-FORS`), and enable curve-free FRI-STARK proving via [`rust/zk-stark/`](../../rust/zk-stark/) (`SpendProofV2::CurveFreeStark`) for post-quantum privacy-preserving spends.
- **Value Delivered:** Full blockchain-grade supply auditability and single-spend safety with web-scale latency, predictable cloud TCO, and machine-checked Lean 4 mathematical assurance.
