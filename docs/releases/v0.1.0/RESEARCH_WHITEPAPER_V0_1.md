# Torn Note: Zero-Utility Compromise Authorization and Witnessed Sharded Tokenization Under Machine-Checked Formal Verification

**Author:** Darshan Govind Redkar  
**Date:** December 2026  
**Artifact Version:** Technical Report & Architecture Paper (v1.0 — Track 1 Parity + Phase 2 Rust Chain-of-Trust Baseline)  
**Repository:** [torn-note-cryptography](https://github.com/darshanredkar11/torn-note-cryptography)

---

## Abstract

Conventional authorization binds operational authority to long-lived identities, bearer sessions, or persistent hot signing keys whose compromise yields unbounded future capability. **Torn Note** separates long-lived identity (`master`) from a **finite, issuer-committed inventory** of single-use split-custody authorization objects ("notes" carrying pairs $A_i, B_i$), binds each spend to an authoritative canonical transaction digest, and replaces global smart-contract replication with a **witnessed append-only transparency log** (IETF SCITT RFC 9942 / RFC 9943 and C2SP `tlog-tiles`) coupled to **linearizable sharded nullifier consensus**.

The architecture is built around a **zero-utility compromise** objective: partial factor compromises, intercepted authorizations, post-spend key extractions, unlogged batch manifests, equivocating log views below quorum, and attacker-invented keypairs leave an adversary with mathematically non-actionable material. We validate the complete protocol core, zero-knowledge relation, `GF(256)` Shamir vault, and Chain-of-Trust transparency log in **Lean 4 (`v4.36.0`)** across six modules with zero `sorry` placeholders. Formalization uncovered five concrete specification and implementation bugs—including odd-leaf Merkle duplication ambiguity, non-injective raw byte concatenation, unconstrained quadratic selector malleability, $s = 0$ BabyJubjub identity-point acceptance, and an insufficient $2k > n$ Byzantine witness bound—all of which we close in code and lock across **four runtimes** (Lean 4, Rust 3-crate workspace, Java 21, and Node.js + Circom 2.2.3) against a shared cross-language golden vector (`vectors/v1_golden.json`). Finally, we expose standard **W3C VCDM 2.0 COSE envelopes** (`application/vc+cose` and `application/vp+cose`) with embedded RFC 9942 transparency receipts and OpenID4VP challenge binding (`verify_and_spend_vp`).

**Contributions.**
1. **Zero-Utility Compromise Authorization Model:** A 3-of-3 split-custody note commitment and canonical action-binding protocol proven resistant to all strict-subset key compromises and out-of-inventory key fabrication.
2. **Machine-Checked Lean 4 Validation & Counterexamples:** End-to-end formal proofs across `Merkle`, `Authorization`, `SpendStateMachine`, `ZKRelation`, `ShamirGF256`, and `TrustLog`, together with five explicit counterexamples proving why naive constructions fail.
3. **Blockchain-Free Witnessed Chain of Trust:** Decoupling immutable delegation/issuance/revocation history (RFC 6962 / C2SP `tlog` with $2k > n + f$ witness co-signing and RFC 9943 admission quotas) from deterministic sharded nullifier state (`u32_be(eta[0..4]) % M`) with periodic `SpendBatchAnchor` checkpoints.
4. **Standards-Aligned Multi-Runtime Implementation:** Parity-tested Lean 4, Rust (`trust-log`, `nullifier-registry`, `vc-envelope`), Java 21 WebAuthn wallet, Node.js reference, and Circom 2.2.3 R1CS circuit (`16,671` non-linear constraints) verified with measured local microbenchmarks.

---

## 1. Introduction & Threat Model

High-impact state transitions—treasury payouts, supplier bank-account updates, custody releases, and delegated machine payments—fail catastrophically when a single hot credential or runtime session is exfiltrated. Standard defense-in-depth attempts to *prevent* every endpoint or transport breach; once an adversary extracts a bearer credential or hot private key, remaining defense collapses into retrospective auditing.

Torn Note asks a sharper structural question:

> *Can a pre-issued, finite, issuer-committed inventory of single-use split-custody objects—paired with witnessed transparency logs, sharded atomic nullifiers, and strict canonical transaction binding—reduce the utility of partial or post-spend compromise to zero while avoiding global blockchain execution overhead?*

### 1.1 System Architecture Overview

```mermaid
flowchart TB
    T0["Tier 0: Offline Root Anchor (HSM / M-of-N)"] -->|"signs DelegationCert & Revoke"| TL["Witnessed TrustLog (RFC 9943 Policy + C2SP tlog)"]
    T1["Tier 1: Delegated Issuer (Quota Bounded)"] -->|"signs BatchManifest"| TL
    TL <-->|"POST /add-checkpoint (2k > n + f)"| W["Independent Witness Pool (C2SP tlog-witness)"]
    TL -->|"issues RFC 9942 COSE Receipt (vds=395, vdp=396)"| H["Holder / Wallet (master + A_i + B_i across hosts)"]
    H -->|"AuthorizationVp (application/vp+cose + nonce + aud)"| V["Verifier & OpenID4VP Gate (verify_and_spend_vp)"]
    V -->|"shard_id = u32_be(eta[0..4]) % M"| NR["Sharded Nullifier Registry (commitCount <= 1)"]
    NR -->|"periodic SpendBatchAnchor"| TL
```

### 1.2 Active Adversary & Compromise Model

We analyze security against a probabilistic polynomial-time (PPT) adversary $\mathcal{A}$ operating over five explicit threat surfaces:
1. **Partial Host / Device Compromise:** $\mathcal{A}$ may compromise any strict subset of $\{ \text{master}, A_i, B_i \}$ (for example, breaching an application server holding `master` or one mobile enclave holding $A_i$), **but not all three factors for the same active note simultaneously**.
2. **Runtime Memory Exfiltration & Post-Spend Capture:** $\mathcal{A}$ may scrape runtime memory during or after transaction execution to extract $(sk_{A,i}, sk_{B,i})$ or intercept valid authorization signatures in flight.
3. **Malicious Coordinator / Relayer:** $\mathcal{A}$ controls the network and presentation orchestrator, replaying presentations, swapping transaction fields (`amount`, `beneficiary`, `nonce`, `aud`), or attempting to splice note keys across manifests or envelopes.
4. **Byzantine Log Witnesses:** Up to $f$ out of $n$ configured transparency witnesses may collude, sign conflicting forks, or stall checkpoint advancement.
5. **Compromised Delegated Issuers:** A Tier 1 delegated issuer's signing key may be compromised to attempt secret minting (unlogged `BatchManifest`s), exceeding `max_note_count` or `max_batches`, or continuing issuance past revocation.

**Assumptions outside scope:** Compromise of the Tier 0 Root Anchor key, simultaneous compromise of all 3 custody factors of an unspent note, social engineering causing an authorized user to approve a valid canonical digest, side-channel leakage on local devices, and non-atomic deployment storage.

### 1.3 Classical / AI-Accelerated Exploitation vs. Quantum Breaks

A frequent category error in applied cryptography discussions is conflating AI-driven cyberattacks with mathematical breaks of elliptic curves. **Neither AI nor classical compute solves the discrete logarithm problem on Ed25519 or P-256**; breaking Ed25519/P-256 directly requires fault-tolerant quantum computers running Shor's algorithm, and under such a break `EUFCMA` fails for root manifests as well.

Where AI *does* fundamentally alter the threat landscape is **automated vulnerability discovery, exploit synthesis, memory scraping, and credential harvesting against runtime endpoints**. Torn Note's architecture neutralizes these classical/AI-accelerated vectors structurally:
- **Cross-device non-convergence:** Keeping `master`, $A_i$, and $B_i$ on physically separated hosts ensures runtime scraping on one machine captures at most a strict subset.
- **Single-signature note lifetimes:** Each $(sk_{A,i}, sk_{B,i})$ signs at most once in its lifecycle, eliminating repeated-nonce or biased-nonce lattice/ECDSA key-recovery attacks across transactions on note factors.
- **Algorithm agility:** All Lean core proofs (`CryptoSpec`) and V1 envelopes are parameterized over the signature scheme, permitting drop-in migration from Ed25519/P-256 to post-quantum signatures (e.g., ML-DSA) without altering inventory commitments, canonical binding, or spend state transitions.

### 1.4 Formal Definition: Zero-Utility Compromise

**Definition 1 (Zero-Utility Compromise).** Let $\Pi$ be an authorization and spend system with committed issuer state $R$, verifier policy $\mathcal{P}$, and atomic spend store $\mathcal{S}$. $\Pi$ satisfies *zero-utility compromise* with respect to an attack class $\mathcal{C}$ if, for every adversary $\mathcal{A} \in \mathcal{C}$:
1. *(Unspendability / Non-Amplification)* Any authorization object fabricated or exfiltrated under $\mathcal{C}$ is accepted by the honest verifier with at most negligible advantage over `EUFCMA` and `CRHF` breaks;
2. *(Non-Malleability)* Intercepted valid signatures for transaction $T$ validate only for $T$ under the exact committed note and batch; and
3. *(Zero Information Leakage on Encrypted Vaults)* Any $< t$ threshold shares captured from a vault yield zero information-theoretic Shannon entropy reduction about the underlying DEK.

---

## 2. Cryptographic Primitives & Protocol Construction

### 2.1 Canonical Injective Tuple Serialization (`encodeTuple`)

To prevent boundary-ambiguity collisions where distinct tuples share identical byte concatenations (e.g., `"ab" || "c" == "a" || "bc"`), every multi-field Core and V1 preimage uses 4-byte big-endian length prefixing:

$$\text{encodePart}(x) = \text{BE}_{32}(|x|) \parallel x, \qquad \text{encodeTuple}(x_1, \dots, x_m) = \text{encodePart}(x_1) \parallel \dots \parallel \text{encodePart}(x_m)$$

All variable-size elements satisfy $|x_j| < 2^{32}$. Legacy unprefixed concatenation in `node/index.js` and `TornNote.java` is hard-gated behind an explicit opt-in flag (`allowLegacyRawConcat`) disabled by default.

### 2.2 Domain-Separated Padded Merkle Inventory

For a batch of $N \ge 1$ notes, let each note $i \in \{0, \dots, N-1\}$ hold identifier $\text{id}_i$ and independent public keys $\text{pk}_{A,i}, \text{pk}_{B,i}$. Under Track 1 parity, leaf, internal node, and padding hashes are strictly domain-separated by single-byte tags:

$$L_i = \text{SHA-256}\big(\texttt{0x00} \parallel \text{encodeTuple}(\texttt{"TORN-NOTE/leaf/v1"}, \text{id}_i, \text{pk}_{A,i}, \text{pk}_{B,i})\big)$$

$$E = \text{SHA-256}\big(\texttt{0x02} \parallel \texttt{"TORN-NOTE/empty-leaf/v1"}\big)$$

$$H_{\text{node}}(u, v) = \text{SHA-256}\big(\texttt{0x01} \parallel u \parallel v\big)$$

The tree depth is $d = \text{expectedDepth}(N) = 0$ if $N = 1$ and $\lceil \log_2 N \rceil$ otherwise. Trailing slots $N, \dots, 2^d - 1$ are filled with $E$ rather than duplicating the final leaf $L_{N-1}$. Every verifier (`Merkle.lean`, `node/index.js`, `TornNote.java`, `zk/reference.js`, `vc-envelope`) enforces four mandatory invariants:

$$N \ge 1, \quad 0 \le \text{idx} < N, \quad |\pi| = \text{expectedDepth}(N), \quad (\text{idx} \ggg |\pi|) = 0$$

and checks that every proof direction bit matches the corresponding binary bit of $\text{idx}$.

### 2.3 3-of-3 Split Custody & Additive Key-Homomorphism Scaffolding

In the current production prototype, an issuer commits root $R$ in `InventoryManifest(inventoryId, N, R)` under its long-lived key $\text{sk}_I$. At spend time, three independent keys—`master`, factor $A_i$, and factor $B_i$—sign a transaction-bound digest, yielding $\Sigma = (\sigma_M, \sigma_A, \sigma_B)$.

For future single-signature aggregation (e.g., FROST / threshold Schnorr), the key model admits additive group scaffolding over any commutative $\mathbb{Z}$-module $(G, +)$ with generator $G_0$: if factor scalars satisfy $s = x + z_A + z_B$, then the composite public key equals $sG_0 = xG_0 + z_A G_0 + z_B G_0 = X + Z_A + Z_B$, formalized independently in `Authorization.lean` (`scaffolding_key_homomorphism`). Note that the deployed 3-signature construction does **not** reconstruct any private scalar; $x, z_A, z_B$ remain isolated across custody domains.

### 2.4 Canonical Action & V1 WebAuthn Binding

To bind authorization to authoritative server-side transaction snapshots rather than client-supplied strings:
1. **`TransactionEnvelopeV1`:** Encodes fixed schema fields `(1, transactionId, tenantId, subjectId, audience, actionType, targetId, resourceVersion, policyVersion, sorted(payloadFields), nonce, issuedAt, expiresAt)` into $B_{\text{tx}}$ and hashes $H_{\text{tx}} = \text{SHA-256}(\texttt{"TORN-NOTE/transaction/v1\0"} \parallel B_{\text{tx}})$. Tenant-scoped idempotency keys hash `"TORN-NOTE/idempotency-key/v1\0"` (with the Track 1 fix replacing an escaped literal `\\0` with a true NUL byte `\0`) over `(tenantId, transactionId)`.
2. **`NoteAuthorizationEnvelopeV1`:** Binds $H_{\text{tx}}$ to `(inventoryId, R, noteId, pk_M, pk_A, pk_B)` into $D_{\text{note}}$ under `"TORN-NOTE/note-authorization/v1\0"`.
3. **`boundAuthorizationDigest`:** Produces the signing challenge $D_{\text{bound}} = \text{SHA-256}(\texttt{"TORN-NOTE/bound-authorization/v1\0"} \parallel \text{encodeTuple}(R, \text{id}_i, \text{pk}_{A,i}, \text{pk}_{B,i}, D_{\text{note}}))$, cryptographically separated from legacy `"TORN-NOTE/tx/v1"`.
4. **WebAuthn Step-Up & WYSIWYS Boundary:** `YubicoWebAuthnAssertionEngine` binds step-up assertions to `(tenantId, subjectId, sid, RP ID, exact origin allowlist)` with `UserVerificationRequirement.REQUIRED`. Because standard WebAuthn authenticators lack an independent trusted transaction display, relying parties must pair Torn Note with an out-of-band or multi-device trusted approval path before claiming What-You-See-Is-What-You-Sign (WYSIWYS).

### 2.5 Experimental Circom 2.2.3 Zero-Knowledge Relation

For unlinkable spends where `(noteId, pk_A, pk_B)` must remain hidden, `zk/circuit/TornNote.circom` (depth 8, Poseidon over BN254 + BabyJubjub) proves knowledge of private witness $w = (x, z_A, z_B, \text{noteId}, r, \text{siblings}[8], \text{pathBits}[8], \text{messageHash})$ against public statement $\text{pub} = (\text{root}, \texttt{batch\_id}, \eta, D_{\text{tx}})$:

1. **Strict non-zero subgroup scalar bounds:** For each $s \in \{x, z_A, z_B\}$, `ValidBabyJubScalar` verifies `IsZero()(s) === 0`, decomposes `Num2Bits(253)`, and enforces $s < \text{subOrder}$ via `CompConstant(subOrder - 1)` so $0 < s < \ell_{\text{BabyJub}}$ ($\ell_{\text{BabyJub}} = 2736030358979909402780800718157159386076813972158567259200215660948447373041$).
2. **In-circuit key derivation & leaf commitment:** `BabyPbk` computes $(X, Z_A, Z_B)$ internally from $(x, z_A, z_B)$; $L = \text{Poseidon}_9(1, \text{noteId}, X_x, X_y, Z_{Ax}, Z_{Ay}, Z_{Bx}, Z_{By}, r)$.
3. **Quadratic Merkle inclusion:** At each level $i \in [0, 8)$, enforces $b_i(b_i - 1) = 0$ and selects $\text{left}_i = \text{cur}_i + b_i(\text{sib}_i - \text{cur}_i)$, $\text{right}_i = \text{sib}_i + b_i(\text{cur}_i - \text{sib}_i)$, asserting $\text{cur}_8 = \text{root}$.
4. **Batch-scoped deterministic nullifier:** $K_N = \text{Poseidon}_4(2, x, z_A, z_B)$ and $\eta = \text{Poseidon}_4(3, K_N, \text{noteId}, \texttt{batch\_id})$. Notice $\eta$ is intentionally independent of $\text{messageHash}$ and $D_{\text{tx}}$.
5. **Transaction context binding:** $D_{\text{tx}} = \text{Poseidon}_5(5, \text{root}, \texttt{batch\_id}, \eta, \text{messageHash})$.

`zk/reference.js` implements the SHA-256 + P-256 specification twin with `EMPTY_LEAF` padding, strict depth/index bounds, `batchId` binding, and deterministic canonical JSON sorting.

*Privacy Caveats & Proving Assumptions:* Hiding `noteId`, keys, and salt proves *witness privacy*, not automatic global unlinkability: the effective anonymity set depends on active eligible notes in a batch rather than raw capacity ($256$), and timing, amounts, network metadata, or root reuse remain observable unless padded/batched externally. Production Groth16 deployments further require audited trusted-setup ceremonies and malicious-prover soundness reviews.

---

## 3. Machine-Checked Formal Verification in Lean 4

The protocol mathematics and state invariants are formalized in Lean 4 (`v4.36.0`, Lake 5.0.0) across six modules compiled cleanly with `lake clean && lake build` (`16` jobs, zero `sorry`, zero warnings).

### 3.1 Core Theorems & Verified Security Properties

| Module | Theorem / Definition | Formal Guarantee & Hypotheses |
|---|---|---|
| `Merkle.lean` | `encodeTuple_injective` | `encodeTuple ps = encodeTuple qs` $\implies$ `ps = qs` when `ps.length = qs.length` and each part `< 2^32` |
| `Merkle.lean` | `perfectTree_verify_sound` | Under `HashInjective h`, bottom-up path verification uniquely recovers `tree.leafAt path = some leafVal` |
| `Merkle.lean` | `verifyMerkleStrict_rejects_padding_slot`, `verifyMerkleStrict_rejects_high_bits` | Unconditionally rejects `index >= noteCount` and `(index >>> proof.length) != 0` |
| `Authorization.lean` | `verifyCore_complete` | Honestly issued, unspent notes with valid signatures are always accepted |
| `Authorization.lean` | `strict_subset_insufficiency` | Under `EUFCMA`, compromise of any strict subset of `{M, A, B}` (all 7 subsets) yields rejection (`= false`) |
| `Authorization.lean` | `no_out_of_inventory_fabrication` | Under `EUFCMA` + `CollisionResistant`, even a compromised `pkMaster` + invented `(skA', skB')` cannot gain acceptance outside the issuer's committed tree |
| `Authorization.lean` | `exact_action_binding_legacy`, `v1_prevents_note_splicing`, `legacy_and_bound_domain_separated` | Prevents transaction tampering, cross-note/cross-inventory splicing, and V1/legacy signature reuse |
| `Authorization.lean` | `scaffolding_key_homomorphism` | `s = x + zA + zB` $\implies$ `sG = X + ZA + ZB` over any `GroupModule R G` |
| `SpendStateMachine.lean` | `reachable_store_invariant`, `terminal_state_immutable` | By trace induction over `create/claim/commit/invalidate`, $\forall k,\, \text{commitCount}(k) \le 1$, `spentNotes k = true ↔ commitCount k = 1`, outbox tracks spent keys, and terminal states never revert |
| `ZKRelation.lean` | `nullifier_independent_of_transaction`, `same_note_distinct_tx_same_nullifier`, `nullifier_uniquely_binds_note_secrets` | Equal `(x, zA, zB, noteId, batchId)` always yields equal $\eta$ across distinct transactions; under hash injectivity, equal $\eta$ uniquely forces equal secrets and `batchId` |
| `ZKRelation.lean` | `no_scalar_alias_below_suborder`, `circom_rejects_zero_scalar` | Eliminates modular scalar aliasing (`0 < s < babyJubSubOrder`) and rejects $s = 0$ |
| `ShamirGF256.lean` | `gfMul_inv_cancel`, `shamir_two_share_reconstruct`, `shamir_single_share_perfect_secrecy`, `shamir_two_of_three_perfect_secrecy`, `admitAll_sound` | Proves `GF(2^8)` (`0x11b`) field axioms, 2-of-n Lagrange recovery, $(t-1)$-share information-theoretic secrecy ($t \in \{2,3\}$), and signature/uniqueness admission in `boundDecrypt` |
| `TrustLog.lean` | `tlogRoot_injective_same_len`, `consistency_proof_sound` | Under `LogCRHF` (`leaf_inj`, `node_inj`, `disjoint`), verified `verifyCProof` forces `xs <+: ys` (entry-for-entry prefix extension for all $i < n_1$) |
| `TrustLog.lean` | `quorum_honest_intersection`, `witness_quorum_anti_equivocation` | Under $2k > n + f$ with $\le f$ Byzantine witnesses, any two $k$-of-$n$ witness quorums intersect in at least one honest witness, forcing linear prefix consistency |
| `TrustLog.lean` | `delegation_quota_invariant` | Over `PolicyAdmittedLog`, cumulative `issuedBatchCount <= capBatches` and `issuedNoteCount <= capBatches * capNotes` |

### 3.2 Axiom Audit

All theorems in `Merkle`, `Authorization`, `SpendStateMachine`, `ZKRelation`, `TrustLog`, and the generic field/secrecy/admission theorems in `ShamirGF256` rely exclusively on Lean's standard logical foundation (`propext`, `Classical.choice`, `Quot.sound`). The concrete `BitVec 8` `GF(256)` ring-law lemmas in `ShamirGF256.lean` (`gfMul_comm`, `gfMul_assoc`, `gfMul_inv_cancel`, etc.) additionally rely on Lean's built-in `bv_decide` LRAT-checked SAT certificate axiom (`_native.bv_decide.ax_*`).

### 3.3 Five Machine-Checked Counterexamples Surfaced During Verification

Formalizing directly against existing prototype code exposed five real vulnerabilities/divergences, each proved as a machine-checked counterexample theorem:

1. **Odd-Leaf Duplication Collision (`odd_leaf_duplication_root_collision`):** When trailing odd leaves are duplicated (`H(last, last)`), $\text{merkleRoot}([a, b, c]) = \text{merkleRoot}([a, b, c, c])$. Without explicit `noteCount` and index-bound verification, an attacker or misconfigured verifier can conflate index `2` with padding slot `3`. *Fix:* Domain-separated `EMPTY_LEAF` padding (`padded_tail_distinct_from_dup`) plus strict depth/index checks (`verifyMerkleStrict`).
2. **Quadratic Selector Malleability Without Boolean Constraint (`selector_malleable_without_boolean_constraint`):** In Circom `PrivateMerkleMembership`, omitting $b(b - 1) = 0$ allows an adversarial witness $b = 2$ whenever $\text{cur} \ne \text{sib}$ to produce $\text{cur} + 2(\text{sib} - \text{cur}) = 2\text{sib} - \text{cur} \notin \{\text{cur}, \text{sib}\}$, forging valid roots from non-members.
3. **Zero-Scalar Boundary Divergence (formerly `circom_allows_zero_scalar` $\to$ `circom_rejects_zero_scalar`):** The pre-Track-1 circuit permitted $s = 0$ (mapping to the BabyJubjub identity point $(0,1)$), whereas `zk/reference.js` enforced $0 < s < \text{order}$. *Fix:* Added `IsZero()` (`nonZero.out === 0`) to `ValidBabyJubScalar`, and tightened `ZKRelation.lean` to `circom_rejects_zero_scalar`.
4. **Insufficiency of $2k > n$ Under Byzantine Witnesses (`two_k_gt_n_insufficient_with_one_byzantine`):** With $n = 3$ witnesses, $k = 2$ satisfies $2k > n$ ($4 > 3$), yet if $f = 1$ witness ($w_2$) is Byzantine, two quorums $Q_1 = \{w_0, w_2\}$ and $Q_2 = \{w_1, w_2\}$ intersect *only* at the Byzantine witness $w_2$, allowing a split-view fork. Tolerating $f$ Byzantine witnesses requires **$2k > n + f$** (e.g., $k = 3$ of $n = 4$ for $f = 1$).
5. **Detective vs. Preventive Quota Enforcement (`unpoliced_log_allows_over_issuance`):** An append-only log that validates only signatures and Merkle extension allows a compromised delegate (`maxNoteCount = 10`, `maxBatches = 1`) to append two valid-looking batches totaling $20 > 10$ notes. Enforcement must combine an RFC 9943 Registration Policy at log append time (`PolicyAdmittedLog`) with verifier-side `batch_seq < max_batches` slot checks.

---

## 4. Witnessed Chain of Trust & Sharded Nullifier Consensus

If a tokenization platform strips a blockchain down to its irreducible security functions, only two remain: **(i) verifiable supply/issuance rules** and **(ii) linearizable double-spend prevention**. Torn Note isolates these two concerns into separate planes:

```text
Plane A (Immutable Supply / Delegation / Revocation):  RFC 9943 Policy + C2SP tlog + 2k > n + f Witnesses
Plane B (Linearizable Single-Spend Consensus):         Deterministic Sharded Nullifier State (commitCount <= 1)
```

### 4.1 4-Tier Chain of Trust & RFC 9942 / 9943 Integration

1. **Tier 0 → Tier 1 (`DelegationCert` & `RevocationEvent`):** Offline Root Anchor signs bounded capabilities `(delegate_id, delegate_pk, max_note_count, max_batches, asset_scope, valid_until_ms, revocation_epoch)` and monotonic revocations.
2. **Tier 1 → Tier 2 (`BatchManifest`):** Delegated issuer signs `(delegate_id, batch_id, batch_seq, note_count, merkle_root)`. The Transparency Service executes `RegistrationPolicy::validate_and_apply`, admitting the batch only if an active, unrevoked delegation exists, $1 \le \text{note\_count} \le \text{max\_note\_count}$, `issued_batches < max_batches`, and `batch_seq == issued_batches`.
3. **Pinned `LogCRHF` + RFC 9942 COSE Receipts:** Statements are serialized deterministically (CBOR) and hashed as $\text{SHA-256}(\texttt{0x00} \parallel \text{statement})$ (leaves) and $\text{SHA-256}(\texttt{0x01} \parallel L \parallel R)$ (internal nodes) using RFC 6962 `largestPow2Lt` splits, producing immutable C2SP `tlog-tiles` (`TILE_WIDTH = 256`). Every inclusion receipt is emitted as a tagged `COSE_Sign1` (tag `18`) with protected `alg = -8` (EdDSA), `kid = origin`, and `vds` (`395 -> 1` for RFC 9162 SHA-256), plus unprotected `vdp` (`396`) carrying `(tree_size, leaf_index, inclusion_path, checkpoint, witness_cosignatures)`.
4. **Witness Anti-Equivocation (`POST /add-checkpoint`):** Each witness persists `(last_size, last_root)` per origin, verifies the log signature and RFC 6962 `SUBPROOF` consistency proof (`verify_consistency`), and returns `409 Conflict` on any size rollback, `old_size` mismatch, root equivocation at equal size, or broken consistency proof. Verifiers enforce $2k > n + f$ (`WitnessPolicy::validate`) and `checkpoint.timestamp_ms + max_checkpoint_age_ms >= now_ms` so offline verifiers cannot accept stale pre-revocation checkpoints.

### 4.2 Deterministic Sharded Nullifiers & Periodic Epoch Anchoring

Stateless verification of Merkle proofs, signatures, and RFC 9942 receipts scales horizontally across CDNs and edge verifiers. Only single-spend mutual exclusion requires linearizable state, partitioned deterministically across $M \ge 1$ independent nullifier shards:

$$\text{shard\_id}(\eta) = \text{uint32\_be}(\eta[0..4]) \bmod M$$

Each shard runs a linearizable `NullifierShard` state machine (`SpendStateMachine.lean` invariant `commit_count <= 1`):
- **Unseen $\eta$:** Atomically records `Consumed`, sets `commit_count = 1`, queues $\eta$ in the current epoch buffer, and returns an Ed25519-signed `SpendReceipt(registry_id, eta, tx_digest, batch_id, shard_id, shard_epoch)`.
- **Seen $\eta$, identical `(tx_digest, batch_id)`:** Returns the exact persisted `SpendReceipt` idempotently (`200 OK`) without re-queuing or incrementing `commit_count`.
- **Seen $\eta$, conflicting `tx_digest` (or `batch_id`):** Rejects with `DoubleSpendConflict` (**`409 Conflict`** over HTTP).

Periodically per shard epoch, `anchor_spend_batch(shard_id)` computes the `LogCRHF` Merkle root `nullifier_root` over newly consumed epoch nullifiers and appends a shard-signed `SpendBatchAnchor(registry_id, shard_id, epoch, nullifier_count, nullifier_root)` event into `TrustLog` via `append_with_witnesses`, advancing `shard_epoch` only upon witnessed commit.

---

## 5. Standards Interoperability: W3C VCDM 2.0 & OpenID4VP

To interoperate with standard verifiable-credential ecosystems without custom wire ad-hoc formats, `rust/vc-envelope/` wraps Tier 0–2 artifacts and Torn Note spend proofs in W3C **VCDM 2.0 COSE** (`application/vc+cose` and `application/vp+cose` tagged `COSE_Sign1`) using `did:key:z6Mk...` Ed25519 identifiers:

1. **`DelegationVc` (`TornNoteDelegationCredential`):** Issued by Root Anchor (`did:key`), carrying `(certId, delegateId, delegatePk, maxNoteCount, maxBatches, scope, revocationEpoch)` in `credentialSubject`, validity bounds `(validFrom, validUntil)`, and `TransparencyLogReceipt` in `evidence`.
2. **`BatchManifestVc` (`TornNoteBatchManifestCredential`):** Issued by the delegated issuer (`did:key`), carrying `(batchId, batchSeq, merkleRoot, noteCount, delegationCertId, delegateId)` and its `TransparencyLogReceipt` in `evidence`.
3. **`AuthorizationVp` (`TornNoteAuthorizationPresentation`):** Holder-signed OpenID4VP presentation bundling `[DelegationVc, BatchManifestVc]`, verifier-issued `nonce`, verifier `aud`, and `tornNoteAuthorization` (`txDigest, batchId, noteIndex, merkleProof, nullifier, spendProof`).

```text
Algorithm 1: verify_and_spend_vp
Input: vp_cose, expected_nonce, expected_aud, root_pk, log_pk, origin, witness_policy, revocation_view, registry, now_ms
1. Verify holder COSE_Sign1 on AuthorizationVp; check types, nonce == expected_nonce, aud == expected_aud.
2. Verify DelegationVc signature under root_pk and validity window; extract delegate_pk.
3. Verify BatchManifestVc signature under delegate_pk; enforce did_key(BatchManifestVc.issuer) == delegate_pk,
   delegation_cert_id match, validity window, note_count <= max_note_count, batch_seq < max_batches.
4. Verify both RFC 9942 COSE inclusion receipts in evidence against witness_policy (2k > n + f) and freshness;
   confirm decoded TrustLogEvent claims match credentialSubject fields bit-for-bit.
5. Reject if DelegationVc.revocation_epoch < revocation_view.min_revocation_epoch, or any verified
   RevocationEvent in TrustLog targets cert_id, delegate_id, or batch_id.
6. Verify inner Torn Note Merkle path (CoreV1 domain-separated 0x00/0x01 + strict bounds) and optional
   factor signatures against BatchManifestVc.credentialSubject.merkle_root and batch_id.
7. Atomically commit (nullifier, tx_digest, batch_id) in NullifierRegistry; return (SpendReceipt, Summary).
```

---

## 6. Implementation, Cross-Language Parity & Evaluation

### 6.1 Multi-Runtime Architecture & Golden Vector Lock

Four independent toolchains enforce byte-level parity against [`vectors/v1_golden.json`](../../../vectors/v1_golden.json) (a 3-note odd-leaf `EMPTY_LEAF` tree, V1 wallet envelopes, Ed25519 deterministic signatures, and `zkReference` vectors):

| Toolchain | Scope & Verified Targets | Latest Observed Test / Build Result |
|---|---|---|
| **Lean 4** (`v4.36.0`) | 6 formal modules (`lean/TornNoteFormal/*.lean`) | `lake clean && lake build`: **16 jobs passed**, `0` warnings, `0` `sorry` |
| **Rust** (`rustc 1.97.0`) | `trust-log`, `nullifier-registry`, `vc-envelope` | `cargo test --offline --workspace --all-targets`: **16/16 tests passed** (`6` + `3` + `7`), `0` warnings |
| **Java 21** (Gradle 9.2.0) | `TornNote`, V1 WebAuthn wallet, golden vector tests | `:test` **4/4 passed**; `:business-identity-wallet:test` **27 passed, 0 failed** (`6` Mongo specs skipped offline) |
| **Node.js** (`v24.5.0`) | Core, Shamir, Bound Shamir, Vault, `zk/reference.js` | `npm test`: **49/49 tests passed**, `0` skipped |
| **Circom** (`2.2.3`) | `zk/circuit/TornNote.circom` (depth 8, public `batch_id`, `IsZero`) | **16,671** non-linear + **4,944** linear constraints (`4` pub, `22` priv, `21,622` wires); **256** positive + **16** adversarial rejections + **10,000** differential vectors passed |

### 6.2 Measured Microbenchmark Results

All numbers below were directly measured on Apple Silicon (`darwin arm64`, Node `v24.5.0`, OpenJDK `21.0.3`):

**Table 1 — Java End-to-End Sign+Verify (`:business-identity-wallet:compare`, 3 rounds × 1,000 ops, 150 warm-up/round):**

| Authorization Model | Median Mean (µs/op) | Signatures / Tx | Additional Authorization State |
|---|---:|---:|---|
| Single-key Ed25519 | 912.43 | 1 | Transaction nonce / replay store |
| Conventional 3-of-3 Ed25519 | 2,639.89 | 3 | Signer policy + replay store |
| **Torn Note 3-of-3** | **2,677.51** | 3 | Pre-issued Merkle inventory + spent-note state |

*Observation:* Pre-signing and verifying Merkle membership adds only **37.62 µs/op (+1.43%)** over conventional 3-of-3 Ed25519.

**Table 2 — Node.js 3-Factor Prototype (`node/benchmark.js`, 32 pre-issued notes, 500 rounds):**

| Curve | Sign (ms/tx) | Sign Throughput (tx/s) | Verify (ms/tx) | Verify Throughput (tx/s) | Signature Bytes |
|---|---:|---:|---:|---:|---:|
| Ed25519 | 0.1269 | 7,879.7 | 0.2662 | 3,755.9 | 192 |
| P-256 ECDSA | 0.0725 | 13,792.3 | 0.1689 | 5,921.5 | 214 |

**Table 3 — Bound Shamir Vault (`node/identity-vault-benchmark.js`, 2-of-3 threshold, 512 B payload, 300 ops):**

| Operation | Mean (ms/op) | Throughput (ops/s) |
|---|---:|---:|
| Baseline E2E encrypt + decrypt (local KEK) | 0.0190 | 52,709 |
| Torn Note encrypt + split + enroll | 0.1015 | 9,856 |
| Torn Note sign 2 shares | 0.0761 | 13,148 |
| Torn Note verify + recover + decrypt | 0.2098 | 4,767 |
| **Torn Note E2E encrypt + sign + recover + decrypt** | **0.3807** | **2,627** |

*Analytical Boundary:* Production WAN network RTT, distributed Raft/Paxos shard consensus latency, HSM signing delays, and Hyperswitch connector execution are **not measured** here and remain future empirical systems work; analytical estimates indicate shard throughput scales linearly with independent shard count $M$ because cross-shard coordination is absent on the spend fast path.

### 6.3 Planned Empirical Evaluation (Hyperswitch Payout Lab)

To test Torn Note's empirical advantage under realistic payout orchestration, a planned Rust Hyperswitch benchmark substrate (unimplemented in `v0.1.0`) will compare four in-process authorization models (`A`: Single-key Ed25519, `B`: Conventional 3-of-3 Ed25519, `C`: Signed capability/allowlist with atomic spend, `D`: Torn Note) sharing identical transaction encoding and durable PostgreSQL spend state across eight adversarial scenarios: legitimate payout, amount manipulation, beneficiary substitution, sequential replay, missing factor, concurrent spend, restart/recovery, and out-of-inventory issuance under hot-signer compromise. Both positive and negative equivalence findings against Model `C` will be reported transparently.

---

## 7. Related Work & Conclusion

| System / Paradigm | Supply / Issuance Auditability | Double-Spend Mechanism | Partial Compromise Resilience | Execution / State Overhead |
|---|---|---|---|---|
| **Permissioned / Public Blockchains** (Hyperledger Fabric, EVM L1/L2) | On-chain smart contract ledger | Global block ordering & replicated state | Key theft drains account unless multi-sig | High (global consensus, state replication) |
| **Hyperledger Indy / Aries + AnonCreds** | Ledger DID/schema registry + CL/BBS+ | Revocation registries (accumulators) | Single holder master secret | Medium (ledger + accumulator updates) |
| **Certificate Transparency / Sigstore / IETF SCITT** | Witnessed append-only log (`tlog`, RFC 9942/9943) | None (log records issuance, not single-spend) | Compromised issuer still signs until revoked | Low (immutable log tiles, CDN-friendly) |
| **Zcash / Semaphore** | Global shielded note commitment tree | Global nullifier tree / contract set | Single spending key spends note | High (global Merkle/nullifier sync) |
| **FROST / MuSig2 Threshold Signatures** | None natively | External replay store | Requires $t$-of-$n$ signers; unbounded if hot | Low (1 Schnorr signature, interactive rounds) |
| **Hardware Enclaves (SGX / TDX / HSM)** | Attestation quote | Enclave monotonic counter / DB | Trusted TCB assumption (side-channel risk) | Low–Medium (hardware lock-in) |
| **Torn Note (This Work)** | Witnessed RFC 9942/9943 log + `DelegationCert` caps | Deterministic sharded `NullifierRegistry` ($O(1)$ per shard) | **Zero-utility** under $<3$ factor breach, out-of-batch key theft, or unlogged minting | Low (stateless CDN tiles + sharded nullifiers) |

**Conclusion.** By combining pre-issued split-custody leaves, injective canonical transaction binding, witnessed SCITT transparency logs with a $2k > n + f$ Byzantine quorum bound, and deterministic sharded nullifiers wrapped in VCDM 2.0 COSE envelopes, Torn Note achieves strong accountability and compromise containment without the overhead of a replicated blockchain VM. All mathematical core invariants, witness intersection proofs, and `GF(256)` Shamir properties are machine-checked in Lean 4, and all four runtime stacks share exact golden-vector conformance.

---

## References

1. Laurie, B., Langley, A., Kasper, E. *Certificate Transparency (RFC 6962 / RFC 9162)*. IETF.
2. Birkholz, H., Delignat-Lavaud, A., Fournet, C., et al. *An Architecture for Trustworthy and Transparent Digital Credentials / Supply Chain Integrity, Transparency, and Trust (IETF SCITT, RFC 9943) and COSE Receipts (RFC 9942)*. IETF, 2026.
3. C2SP Specification. *Signed Checkpoints, `tlog-tiles`, and `tlog-witness` Protocol*. Community Cryptography Specification Project.
4. Sporny, M., Longley, D., Chadwick, D. *Verifiable Credentials Data Model v2.0 (VCDM 2.0)*. W3C Recommendation.
5. Terbu, O., Lodderstedt, T., Yasuda, K., Looker, T. *OpenID for Verifiable Presentations (OpenID4VP)*. OpenID Foundation.
6. Schaad, J. *CBOR Object Signing and Encryption (COSE): Structures and Process (RFC 9052)*. IETF.
7. Komlo, C., Goldberg, I. *FROST: Flexible Round-Optimized Schnorr Threshold Signatures*. SAC 2020.
8. Redkar, D. G. *Torn Note Cryptography Repository, Lean 4 Formalization, and Golden Test Vectors*. https://github.com/darshanredkar11/torn-note-cryptography
