# Torn Note: Action-Bound, Finite-Inventory Authorization Under Zero-Utility Compromise — With Machine-Checked Lean 4 Validation

**Author:** Darshan Govind Redkar  
**Date:** December 2026  
**Version:** Whitepaper v1.0 (Lean-Validated Protocol Core)  
**Repository:** [torn-note-cryptography](https://github.com/darshanredkar11/torn-note-cryptography)

> **Scope & Epistemic Boundary:** This whitepaper extends the [pre-evaluation research draft](RESEARCH.md) with a machine-checked [Lean 4 formalization](https://lean-lang.org/) (`v4.36.0`) in [`lean/`](../lean/README.md). Lean proves the protocol's mathematical, algebraic, encoding, and state-machine invariants under explicit cryptographic primitive hypotheses (`EUFCMA`, `CollisionResistant`). It does **not** verify runtime implementations (Node.js, Java, Circom), side-channel resistance, database atomicity in deployment, or the planned Hyperswitch payout benchmarks, which remain open empirical work.

---

## Abstract

Conventional authorization binds authority to long-lived identities, sessions, or signing keys whose compromise grants open-ended capability over future state transitions. **Torn Note** separates long-lived identity (`master`) from a **pre-issued, finite, issuer-committed inventory** of single-use authorization objects ("notes"), binds every authorization to an **authoritative canonical transaction digest**, and enforces **verifier-side atomic one-time consumption**.

The design follows a **zero-utility compromise** principle: rather than assuming every host, device, or transport channel remains unbreached, the protocol ensures that partial factor compromises, intercepted authorizations, post-spend key extractions, and attacker-invented keypairs leave an adversary with mathematically non-actionable material.

We validate the complete protocol core in Lean 4 across five self-contained modules (`Merkle`, `Authorization`, `SpendStateMachine`, `ZKRelation`, and `ShamirGF256`), compiled with zero `sorry` placeholders. The formalization confirms strict-subset compromise resistance across all seven strict subsets of `{master, A, B}`, out-of-inventory anti-fabrication, exact action and note binding, at-most-once spend state invariants, ZK nullifier transaction-independence, and exact `GF(2^8)` (`0x11b`) Shamir reconstruction and $(t-1)$-share secrecy. It also surfaces five concrete specification discrepancies across the prototype implementations that must be resolved before freezing cross-language normative vectors.

---

## 1. Introduction & Zero-Utility Compromise Philosophy

High-impact actions—supplier bank-account changes, treasury payouts, credential releases—commonly fail when an attacker compromises a hot runtime key, steals an authenticated session, or replays/alters an approval in flight.

Torn Note asks a narrower structural question:

> *Can a finite, issuer-committed inventory of single-use, multi-factor authorization objects—distributed across separated custody domains—make partial compromise mathematically useless while bounding worst-case blast radius?*

Instead of relying purely on perimeter defense ("prevent every compromise"), Torn Note targets **zero-utility compromise**:

| What an Attacker Captures | Utility Under Torn Note | Formal Basis |
|---|---|---|
| `< 3` signing factors (e.g., `master` alone, `A` alone, `master + A`) | **Zero** — rejected by verifier | `strict_subset_insufficiency` ([Authorization.lean](../lean/TornNoteFormal/Authorization.lean)) |
| `master` + attacker-generated `(skA', skB')` | **Zero** — rejected unless in issuer-signed root | `no_out_of_inventory_fabrication` ([Authorization.lean](../lean/TornNoteFormal/Authorization.lean)) |
| Valid signatures intercepted in flight | **Zero** for any modified amount/beneficiary or spliced note | `exact_action_binding_legacy`, `v1_prevents_note_splicing` ([Authorization.lean](../lean/TornNoteFormal/Authorization.lean)) |
| `(skA_i, skB_i)` extracted from a spent leaf | **Zero** — note/nullifier already consumed | `reachable_store_invariant` ([SpendStateMachine.lean](../lean/TornNoteFormal/SpendStateMachine.lean)), `same_note_distinct_tx_same_nullifier` ([ZKRelation.lean](../lean/TornNoteFormal/ZKRelation.lean)) |
| `< t` Shamir shares of an encrypted vault DEK | **Zero bits** of DEK entropy (information-theoretic) | `shamir_single_share_perfect_secrecy`, `shamir_two_of_three_perfect_secrecy` ([ShamirGF256.lean](../lean/TornNoteFormal/ShamirGF256.lean)) |

### Cryptographic Precision on Automated / AI-Driven Threats

A recurring confusion in applied security discussions is claiming that AI breaks elliptic-curve cryptography. **Neither AI nor classical compute breaks the discrete-logarithm hardness of Ed25519 or P-256** (the mathematical threat to EC/Ed curves is future fault-tolerant quantum computing via Shor's algorithm). Because Torn Note's formal proofs rely on `EUFCMA`, a direct mathematical break of the signature primitive would also permit forging the issuer manifest signature.

What AI *does* accelerate is **automated vulnerability discovery, implementation exploit generation, runtime memory scraping, credential exfiltration, and social engineering**. Within that real threat model, Torn Note's per-note, cross-device architecture provides four concrete defenses:
1. **Cross-device non-convergence:** When `master`, `Half A`, and `Half B` (and leaf allocations) reside on separate devices or machines, breaching a single endpoint yields at most a useless strict subset.
2. **Post-spend irrelevance:** Extracting `(skA_i, skB_i)` during or after a transaction confers no future authority once the note is atomically consumed.
3. **Elimination of multi-signature leakage on note factors:** A single-use note keypair generates at most one signature in its lifetime, structurally preventing cross-transaction nonce-reuse or biased-nonce key recovery (e.g., on ECDSA/P-256) for `A_i` and `B_i`.
4. **Algorithm agility:** Because the protocol core is parameterized over an abstract `CryptoSpec` ([Authorization.lean](../lean/TornNoteFormal/Authorization.lean), [ARCHITECTURE.md](ARCHITECTURE.md)), Ed25519/P-256 can later be replaced with post-quantum signature schemes (such as ML-DSA) without changing the Merkle inventory, canonical binding, or spend invariants.

---

## 2. Protocol Architecture

Torn Note currently spans four implemented or prototyped planes in this repository:

### 2.1 Core 3-of-3 Inventory Authorization
Implemented in [`node/index.js`](../node/index.js), [`java/src/main/java/io/tornnote/TornNote.java`](../java/src/main/java/io/tornnote/TornNote.java), [`NoteInventoryIssuer.java`](../java/business-identity-wallet/src/main/java/io/tornnote/wallet/NoteInventoryIssuer.java), and [`AuthorizationVerifier.java`](../java/business-identity-wallet/src/main/java/io/tornnote/wallet/AuthorizationVerifier.java):
1. **Issuance:** The issuer generates $N$ notes, each with `noteId_i` and independent keypairs `(pkA_i, skA_i)`, `(pkB_i, skB_i)`, commits leaves into a Merkle tree with root $R$, and signs an `InventoryManifest(inventoryId, noteCount, R)`.
2. **Authorization:** At execution time, the holder signs the transaction-bound digest with three independent keys: long-lived `master`, note factor `A_i`, and note factor `B_i`. (The prototype uses three separate Ed25519/P-256 signatures rather than reconstructing a composite scalar `s = x + zA + zB`; future FROST integration remains unimplemented.)
3. **Verification & Spend:** A verifier holding only the pinned `trustedIssuerKey` validates the manifest signature, checks `note.index < manifest.noteCount` and `manifest.inventoryId == note.inventoryId`, verifies Merkle inclusion, reconstructs the transaction digest from authoritative state, verifies all three signatures, and atomically records `(inventoryId, noteId)` as spent.

### 2.2 V1 Transaction-Bound WebAuthn + Torn Note Profile
Implemented in [`TransactionEnvelopeV1.java`](../java/business-identity-wallet/src/main/java/io/tornnote/wallet/TransactionEnvelopeV1.java), [`NoteAuthorizationEnvelopeV1.java`](../java/business-identity-wallet/src/main/java/io/tornnote/wallet/NoteAuthorizationEnvelopeV1.java), [`WebAuthnBoundAuthorizationService.java`](../java/business-identity-wallet/src/main/java/io/tornnote/wallet/WebAuthnBoundAuthorizationService.java), and [`BoundAuthorizationStore.java`](../java/business-identity-wallet/src/main/java/io/tornnote/wallet/BoundAuthorizationStore.java):
* Uses fixed-schema big-endian length-prefixed encoding (`H_tx` under `"TORN-NOTE/transaction/v1\0"` and `D_note` under `"TORN-NOTE/note-authorization/v1\0"`).
* Separates V1 signatures (`"TORN-NOTE/bound-authorization/v1\0"`) from legacy `TORN-NOTE/tx/v1` signatures.
* Binds WebAuthn step-up challenges to `(tenantId, subjectId, sessionId, H_tx, D_note)` via conditional `PENDING → VERIFYING → CONSUMED / INVALID / EXPIRED` transitions and transactional outbox insertion.

### 2.3 Experimental ZK Unlinkability Relation
Specified in [`docs/ZK_PROTOCOL.md`](ZK_PROTOCOL.md) and prototyped separately in [`zk/reference.js`](../zk/reference.js) (SHA-256 + P-256) and [`zk/circuit/TornNote.circom`](../zk/circuit/TornNote.circom) (Poseidon + BabyJubjub, depth 8):
* Public statement: `(root, nullifier, txDigest)` (plus `batch_id` in `ZK_PROTOCOL.md`).
* Private witness: `(x, zA, zB, noteId, r, siblings, pathBits, messageHash)`.
* **Note-level nullifier:** $\eta$ is derived from `(x, zA, zB, noteId)` and **never** from `txDigest` or `messageHash`, so spending the same note against two distinct transactions always yields the same $\eta$.

### 2.4 Bound Shamir Identity Vault
Implemented in [`node/shamir.js`](../node/shamir.js), [`node/bound-shamir.js`](../node/bound-shamir.js), and [`node/identity-vault.js`](../node/identity-vault.js):
* Encrypts payloads under AES-256-GCM with a random 32-byte DEK.
* Splits the DEK over $GF(2^8)$ (`0x11b`) at threshold $t \ge 2$ and binds each share presentation via Ed25519/P-256 signatures over `(CONTEXT, shareId, index, x, SHA-256(y), SHA-256(CONTEXT || iv || ct || tag))` against separately stored trusted `factorRefs`.

---

## 3. Lean 4 Formal Validation (`lean/`)

All mathematical models above were formalized in Lean 4 (`v4.36.0`) in [`lean/TornNoteFormal/`](../lean/TornNoteFormal).

### 3.1 Summary of Formalized Modules & Theorems

1. **[`TornNoteFormal/Merkle.lean`](../lean/TornNoteFormal/Merkle.lean)**
   * `natToBE4_injective` & `encodeTuple_injective`: Proves that `uint32_be(len) || bytes` tuple encoding is injective on fixed-arity tuples of length $< 2^{32}$.
   * `rawConcat_not_injective`: Constructs an explicit counterexample (`([1, 2], [3]) ≠ ([1], [2, 3])`) proving raw concatenation is ambiguous.
   * `odd_leaf_duplication_root_collision`: Proves `merkleRoot h [a, b, c] = merkleRoot h [a, b, c, c]` whenever odd trailing leaves are duplicated.
   * `perfectTree_verify_sound`: Proves under `HashInjective h` that bottom-up verification of a depth-matched path uniquely recovers `tree.leafAt path = some leafVal`.
   * `boolean_constraint_iff`, `selector_sound`, `selector_malleable_without_boolean_constraint`: Models lines 36–40 of [`TornNote.circom`](../zk/circuit/TornNote.circom#L36-L40), proving `b * (b - 1) = 0 ↔ b = 0 ∨ b = 1` and proving that omitting it lets `b = 2` forge non-leaf combinations when `cur ≠ sib`.

2. **[`TornNoteFormal/Authorization.lean`](../lean/TornNoteFormal/Authorization.lean)**
   * Defines `CryptoSpec`, `CollisionResistant`, and `EUFCMA` relative to `compromised : PubKey → Prop` and `honestLog : PubKey → List UInt8 → Prop`.
   * `verifyCore_complete`: Honestly issued unspent notes with valid signatures are always accepted.
   * `strict_subset_insufficiency`: Proves rejection whenever at least one of `{pkMaster, pkA, pkB}` is uncompromised and did not honestly sign the authorization message—covering all 7 strict subsets (`∅`, `{M}`, `{A}`, `{B}`, `{M, A}`, `{M, B}`, `{A, B}`).
   * `no_out_of_inventory_fabrication`: Proves that even if `pkMaster` is compromised and an attacker supplies self-consistent `(pkA', pkB')`, acceptance under an uncompromised `trustedIssuerPk` is impossible outside `issuedNotes`.
   * `exact_action_binding_legacy`, `legacy_and_bound_domain_separated`, `v1_prevents_note_splicing`: Proves action non-malleability, legacy/V1 cryptographic separation, and anti-note-splicing for `NoteAuthorizationEnvelopeV1`.
   * `scaffolding_key_homomorphism`: Proves the algebraic identity from [`docs/images/math-model.svg`](images/math-model.svg) (`s = x + zA + zB` implies `sG = X + ZA + ZB`) over any commutative `GroupModule`.

3. **[`TornNoteFormal/SpendStateMachine.lean`](../lean/TornNoteFormal/SpendStateMachine.lean)**
   * Models `BoundAuthorizationStore` states (`pending`, `verifying`, `consumed`, `invalid`, `expired`), `spentNotes`, `outbox`, and a ghost `commitCount` across arbitrary transition traces (`create`, `claimOk`, `claimExpired`, `commitOk`, `commitReject`, `invalidate`).
   * `reachable_store_invariant`: Proves by trace induction that `∀ k, commitCount k ≤ 1`, `spentNotes k = true ↔ commitCount k = 1`, and every `outbox` entry corresponds to a spent note.
   * `terminal_state_immutable`: Proves that `consumed`, `invalid`, and `expired` challenges never transition again.

4. **[`TornNoteFormal/ZKRelation.lean`](../lean/TornNoteFormal/ZKRelation.lean)**
   * `nullifier_independent_of_transaction` & `same_note_distinct_tx_same_nullifier`: Proves that two satisfying witnesses for the same `(x, zA, zB, noteId)` under distinct transactions produce the exact same public `nullifier`.
   * `nullifier_uniquely_binds_note_secrets`: Proves under injective `hashNullKey` and `hashNullifier` that equal nullifiers force equal `(x, zA, zB, noteId)`.
   * `no_scalar_alias_below_suborder`, `circom_allows_zero_scalar`, `strict_rejects_zero_scalar`: Proves scalar-alias elimination below BabyJubjub `subOrder` and formalizes the zero-scalar boundary difference between Circom and `zk/reference.js`.

5. **[`TornNoteFormal/ShamirGF256.lean`](../lean/TornNoteFormal/ShamirGF256.lean)**
   * Implements `gfMul` and `gfInv` (`a^254`) modulo `0x11b` matching `node/shamir.js`, proving `gfMul_comm`, `gfMul_assoc`, and `gfMul_inv_cancel` (via Frobenius $a^{256} = a$ and no-zero-divisors), instantiating `ShamirField UInt8`.
   * `shamir_two_share_reconstruct`: Proves exact 2-of-n Lagrange reconstruction over any `ShamirField F`.
   * `shamir_single_share_perfect_secrecy` & `shamir_two_of_three_perfect_secrecy`: Proves that for any 1 share (when $t=2$) or 2 distinct nonzero shares (when $t=3$) and **every** candidate secret $s' \in F$, a matching polynomial with $P(0) = s'$ exists.
   * `admitAll_sound`: Proves `boundDecrypt` admits only enrolled, signature-verified shares with strictly distinct nonzero `x` coordinates and distinct indices.

### 3.2 Axiom & Verification Audit

* Build command: `cd lean && lake clean && lake build` (`Build completed successfully (14 jobs)`, zero warnings, zero `sorry`).
* Axiom check (`#print axioms`):
  * All theorems in `Merkle`, `Authorization`, `SpendStateMachine`, `ZKRelation`, and the generic Shamir/admission theorems in `ShamirGF256` rely **only** on Lean's standard logical axioms (`propext`, `Classical.choice`, `Quot.sound`).
  * The concrete `BitVec 8` `GF(256)` bit-blasting lemmas in `ShamirGF256.lean` additionally rely on Lean's `bv_decide` LRAT-checked SAT certificate axioms (`_native.bv_decide.ax_*`).

---

## 4. Specification Findings Surfaced by Formalization

Formal modeling against the actual source code identified five concrete discrepancies to close before normative vector publication or Rust integration:

1. **Odd-leaf Merkle duplication ambiguity:** `merkleRoot [a, b, c] = merkleRoot [a, b, c, c]` in `node/index.js`, `TornNote.java`, and `zk/reference.js`. Java's `AuthorizationVerifier` blocks spending the duplicated index via `note.index() < manifest.noteCount()`, whereas `node/index.js` `verifyMerkle` does not check `noteCount` or tree depth, and `TornNote.verifyMerkle` alone ignores bits of `index >= 2^(proof.length)`. *Recommendation:* Adopt domain-separated `0x00`/`0x01` hashing without duplicating odd leaves (or authenticate `noteCount` and enforce `index < noteCount` plus exact depth everywhere).
2. **Non-injective raw concatenation in legacy V1:** `node/index.js` (`leaf`, `txDigest`) and `TornNote.java` (`leaf`, `digest`) concatenate variable-length fields directly. *Recommendation:* Deprecate legacy unprefixed concatenation in favor of `uint32_be(len) || bytes` (`encodeTuple_injective`).
3. **ZK `batch_id` divergence:** [`docs/ZK_PROTOCOL.md`](ZK_PROTOCOL.md) includes `batch_id` in $\eta$, $D_{tx}$, and the public statement, while [`zk/reference.js`](../zk/reference.js) and [`zk/circuit/TornNote.circom`](../zk/circuit/TornNote.circom) omit it (assuming globally unique `noteId`). *Recommendation:* Pick one normative scope rule and align all three artifacts.
4. **Zero-scalar boundary in Circom:** `ValidBabyJubScalar` in `TornNote.circom` allows $s = 0$ (mapping to the BabyJubjub identity point), whereas `zk/reference.js` `publicPoint` rejects $s = 0$. *Recommendation:* Enforce $0 < s < \text{subOrder}$ inside the circuit if zero scalars are disallowed.
5. **Java idempotency domain string literal:** [`TransactionEnvelopeV1.java`](../java/business-identity-wallet/src/main/java/io/tornnote/wallet/TransactionEnvelopeV1.java#L108) uses `"TORN-NOTE/idempotency-key/v1\\0"` (literal `\` and `0`) while line 19 uses `"\0"` (NUL byte).

---

## 5. Future Architecture: Cross-Device Mesh, Chain of Trust & Decentralized Merkle Network

Extending Torn Note from a single-verifier prototype to distributed multi-device custody, delegated issuers, and an anonymous mesh of leaves imposes four formal design requirements:

1. **Consensus-backed nullifier spend state:** Merkle membership (`P3`) and ZK verification are stateless and offline-verifiable, but single-use spend (`P2`) is stateful. Preventing concurrent cross-node double-spends requires linearizable agreement (global consensus or nullifier-sharded BFT ownership) on the nullifier registry.
2. **Constrained Chain of Trust:** Delegating issuance (`Root Anchor → Intermediate Issuer → Batch Root`) requires signed delegation certificates binding `delegatePk`, `maxNoteCount` quota, scope/tenant, validity interval, revocation epoch, and `batch_id` (or globally scoped `noteId`).
3. **No cross-device blind signing:** Separated signing devices (`master`, `A_i`, `B_i`) must verify or render authoritative canonical transaction fields before signing `D_note`, preventing a compromised coordinator from tricking isolated devices.
4. **Mesh anonymity caveats:** In ZK mode, public roots and timing still bound the effective anonymity set; leaves distributed across mesh peers must share sufficiently large batches (or recursive root-of-roots proofs) and use unlinkable transport/relays if peer-level anonymity is desired.

---

## 6. Reproducibility & Current Evidence

| Verification Target | Command | Observed Result |
|---|---|---|
| Lean 4 formal proofs | `cd lean && lake clean && lake build` | Passed (`Build completed successfully (14 jobs)`, zero `sorry`) |
| Node.js & ZK reference suite | `cd node && npm test` | Passed (`43` passed, `0` failed) |
| Java & MongoDB wallet suite | `gradle -p java test` | Not executed in this verification session |
| Circom circuit compilation | `circom TornNote.circom ...` | Not executed in this verification session |
| Hyperswitch payout lab | Planned (`docs/RESEARCH.md`) | Not yet implemented or benchmarked |
