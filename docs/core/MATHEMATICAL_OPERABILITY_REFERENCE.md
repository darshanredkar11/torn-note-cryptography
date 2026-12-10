# Torn Note Mathematical Specification & Component Operability Reference

**Document Scope:** Bottom-up formal specification, algebraic invariants, runtime mappings, and operational contracts for all core protocol layers (Chapters 1–12) plus `v0.2.0` curve-free PQC & active-nullification extensions in [`torn-note-cryptography`](https://github.com/darshanredkar11/torn-note-cryptography).  
**Verified Baseline:** Lean 4 (`v4.36.0`, Lake 5.0.0, **9 modules**), Rust (`rustc` **5-crate workspace**), Java 21 (`Gradle 9.2.0`), Node.js (`v24.5.0`), Circom (`2.2.3` legacy `v0.1.0` reference), and Cross-Language Golden Vectors ([`vectors/v1_golden.json`](../../vectors/v1_golden.json)).

---

## System Pipeline Overview

```mermaid
flowchart LR
    C1["1. encodeTuple"] --> C2["2. Padded Merkle Tree"]
    C1 --> C5["5. Transaction Envelope"]
    C2 --> C4["4. 3-of-3 Split Custody"]
    C3["3. GF(256) Bound Shamir"] --> C4
    C4 --> C5
    C5 --> C7["7. Spend State Machine"]
    C2 --> C6["6. Circom ZK Relation"]
    C6 --> C11["11. Sharded Nullifier Registry"]
    C7 --> C11
    C8["8. TrustLog Merkle & Tiles"] --> C9["9. Byzantine Witness Quorum"]
    C9 --> C10["10. RFC 9943 Policy & RFC 9942 Receipts"]
    C10 --> C12["12. W3C VCDM 2.0 & OpenID4VP"]
    C11 --> C12
    C11 -->|"SpendBatchAnchor"| C8
```

---

## Chapter 1: Canonical Length-Prefixed Tuple Serialization (`encodeTuple`)

### A. Purpose & System Role

`encodeTuple` establishes unambiguous byte boundaries for arbitrary variable-length byte strings prior to hashing or signing. Without length prefixing, variable-length fields (`noteId`, `pubA`, `pubB`, `transaction`) admit concatenation collisions where distinct logical tuples produce identical hash digests.

### B. Formal Mathematical Definition

Let $\mathbb{B} = \{0, \dots, 255\}$ and $\mathbb{B}^* = \bigcup_{k \ge 0} \mathbb{B}^k$. Define bounded byte vectors $\mathbb{B}_{< 2^{32}}^* = \{ x \in \mathbb{B}^* \mid |x| < 2^{32} \}$.

- **4-Byte Big-Endian Length Encoder:** $\mathrm{BE}_{32} : [0, 2^{32}) \to \mathbb{B}^4$:
  $$\mathrm{BE}_{32}(n) = \left[ \left\lfloor \frac{n}{2^{24}} \right\rfloor \bmod 256,\; \left\lfloor \frac{n}{2^{16}} \right\rfloor \bmod 256,\; \left\lfloor \frac{n}{2^8} \right\rfloor \bmod 256,\; n \bmod 256 \right]$$
- **Element & Tuple Encoding:**
  $$\mathsf{encodePart}(x) = \mathrm{BE}_{32}(|x|) \parallel x$$
  $$\mathsf{encodeTuple}([x_1, \dots, x_m]) = \mathsf{encodePart}(x_1) \parallel \dots \parallel \mathsf{encodePart}(x_m)$$

Where Java `DataOutputStream.writeInt` / `ByteBuffer.putInt` writes $\mathrm{BE}_{32}(|x|)$ for byte lengths $|x| \le 2^{31}-1$ (unsigned equivalence holds for all valid positive lengths).

### C. Security Properties & Invariants

| Lean Theorem / Definition | File | Guarantee |
|---|---|---|
| `natToBE4_injective` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | $\mathrm{BE}_{32}(a) = \mathrm{BE}_{32}(b) \implies a = b$ for $a, b < 2^{32}$ |
| `encodePart_prefix_injective` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | Prefix equality of $\mathsf{encodePart}(a) \parallel r_1 = \mathsf{encodePart}(b) \parallel r_2$ forces $a = b \land r_1 = r_2$ |
| `encodeTuple_injective` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | Equal-arity `encodeTuple ps = encodeTuple qs` with all parts $< 2^{32}$ forces $ps = qs$ |
| `rawConcat_not_injective` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | Counterexample: `rawConcat [[1,2],[3]] = rawConcat [[1],[2,3]]` despite `[[1,2],[3]] ≠ [[1],[2,3]]` |

### D. Cross-Runtime Implementation Mapping

| Runtime | Implementation Symbol | File |
|---|---|---|
| **Lean 4** | `natToBE4`, `encodePart`, `encodeTuple` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) |
| **Node.js** | `encodeTuple(parts)` | [`node/index.js`](../../implementations/node/index.js) |
| **ZK Ref (JS)** | `H(...parts)` (`length.writeUInt32BE`) | [`zk/reference.js`](../../zk/reference.js) |
| **Java** | `TornNote.updateLengthPrefixed`, `TransactionEnvelopeV1.writeBytes`, `NoteAuthorizationEnvelopeV1.writeBytes` | [`java/src/main/java/io/tornnote/TornNote.java`](../../implementations/java/src/main/java/io/tornnote/TornNote.java) |
| **Rust** | `push_len_prefixed` (in `policy.rs`, `shard.rs`, `models.rs`) | [`rust/trust-log/src/policy.rs`](../../rust/trust-log/src/policy.rs) |

### E. Operational Contract

- **Preconditions:** Ordered tuple $(x_1, \dots, x_m)$ where arity $m$ is fixed by the protocol domain tag (or prefixed explicitly as a field) and $|x_j| < 2^{32}$.
- **Outputs:** Canonical byte vector $B \in \mathbb{B}^*$.
- **Error Behavior:**
  - Node `encodeTuple`: throws `RangeError('tuple element exceeds 4 GiB')` if `buf.length > 0xffffffff`; throws `TypeError` on unsupported non-byte/non-string inputs.
  - Java `TornNote.encodeAndHashTuple`: throws `IllegalArgumentException("tuple-element-required")` on `null` parts.
  - Legacy raw concatenation in Node (`{ allowLegacyRawConcat: true }`) and Java (`boolean allowLegacyRawConcat`) throws `'legacy-raw-concat-disabled'` / `IllegalStateException("legacy-raw-concat-disabled")` unless explicitly enabled.

### F. Composability & Interface Boundary

`encodeTuple` feeds directly into Leaf Hashing (`0x00 || encodeTuple(...)`), Legacy/Core Digest (`txDigest` / `TornNote.digest`), V1 `boundAuthorizationDigest`, `InventoryManifest` signing messages, and Rust TrustLog canonical signing preimages (`DelegationCert`, `BatchManifest`, `RevocationEvent`, `SpendBatchAnchor`, `SpendReceipt`).

---

## Chapter 2: Domain-Separated Merkle Trees & `EMPTY_LEAF` Padding

### A. Purpose & System Role

Commits an issuer's finite inventory of $N \ge 1$ notes into a single 32-byte digest $R$ so membership of note $i$ can be verified offline in $O(\log_2 N)$ hashes while preventing odd-leaf trailing duplication ambiguities, leaf/internal-node type confusion, and high-bit index aliasing.

### B. Formal Mathematical Definition

Let $\mathcal{H} = \mathbb{B}^{32}$ denote 256-bit SHA-256 digests:
- **Empty Padding Leaf:**
  $$E = \mathrm{SHA\text{-}256}\big(\texttt{0x02} \parallel \texttt{"TORN-NOTE/empty-leaf/v1"}\big) \in \mathcal{H}$$
  (In hex: `ad970fbf62b5f32d94e58762ab952964fd83daa06fa6d5de7697aaabeb2405fb`.)
- **Core Note Leaf:**
  $$L(\mathrm{id}, \mathrm{pk}_A, \mathrm{pk}_B) = \mathrm{SHA\text{-}256}\big(\texttt{0x00} \parallel \mathsf{encodeTuple}([\texttt{"TORN-NOTE/leaf/v1"}, \mathrm{id}, \mathrm{pk}_A, \mathrm{pk}_B])\big)$$
- **Internal Node Hash:**
  $$H_{\mathrm{node}}(u, v) = \mathrm{SHA\text{-}256}\big(\texttt{0x01} \parallel u \parallel v\big), \quad u, v \in \mathcal{H}$$
- **Expected Depth:**
  $$\mathsf{expectedDepth}(N) = \begin{cases} 0 & N = 1 \\ \lceil \log_2 N \rceil & N > 1 \end{cases}$$
- **Padded Tree & Root:** Given $N$ leaves $[L_0, \dots, L_{N-1}]$, form $\tilde{L} = [L_0, \dots, L_{N-1}, \underbrace{E, \dots, E}_{2^d - N}]$ of exact power-of-two length $2^d$ where $d = \mathsf{expectedDepth}(N)$, and fold pairwise via $H_{\mathrm{node}}$ bottom-up until $|level| = 1$.

### C. Security Properties & Invariants

| Lean Theorem / Definition | File | Guarantee |
|---|---|---|
| `odd_leaf_duplication_root_collision` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | Proves naive `merkleRoot [a,b,c] = merkleRoot [a,b,c,c]` |
| `padded_three_leaves_eq`, `padded_tail_distinct_from_dup` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | `padLeaves E [a,b,c] = [a,b,c,E] ≠ [a,b,c,c]` when `c ≠ E` |
| `perfectTree_verify_sound` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | Under `HashInjective h`, verified depth-$d$ path recovers `tree.leafAt path = some leafVal` |
| `verifyMerkleStrict_rejects_padding_slot` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | Unconditionally returns `false` if `noteCount ≤ index` |
| `verifyMerkleStrict_rejects_high_bits` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | Unconditionally returns `false` if `index >>> proof.length ≠ 0` |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Lean 4** | `expectedDepth`, `padLeaves`, `verifyMerkleSteps`, `verifyMerkleStrict` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) |
| **Node.js** | `EMPTY_LEAF`, `expectedDepth`, `padLeaves`, `hashNode`, `leaf`, `merkleRoot`, `merkleProof`, `verifyMerkle` | [`node/index.js`](../../implementations/node/index.js) |
| **ZK Ref (JS)** | `EMPTY_LEAF`, `expectedDepth`, `padLeaves`, `hashPair`, `merkleRoot`, `merkleProof`, `verifyMerkle` | [`zk/reference.js`](../../zk/reference.js) |
| **Java** | `TornNote.emptyLeaf`, `expectedDepth`, `padLeaves`, `hashNode`, `leaf`, `root`, `proof`, `verifyMerkle` | [`java/src/main/java/io/tornnote/TornNote.java`](../../implementations/java/src/main/java/io/tornnote/TornNote.java) |
| **Rust (VC)** | `expected_depth`, `hash_core_leaf`, `hash_core_node`, `verify_core_merkle_strict` | [`rust/vc-envelope/src/models.rs`](../../rust/vc-envelope/src/models.rs) |

### E. Operational Contract

- **Inputs:** `leafHash` (32 B), `proof` (list of 32-B sibling hashes + side in Node/ZK Ref), `root` (32 B), `noteCount` ($\ge 1$), `index` ($\in [0, \text{noteCount})$).
- **Mandatory Verifier Checks:**
  1. `noteCount >= 1` and `0 <= index < noteCount`;
  2. `proof.length == expectedDepth(noteCount)`;
  3. `(index >>> proof.length) == 0` (Node uses division check when `depth >= 32` to avoid 32-bit JS shift masking);
  4. Sibling directions (when carried explicitly) match `(curIndex & 1) === 0 ? 'R' : 'L'`.
- **Errors / Rejections:** Tree builders reject empty leaf arrays (`'empty tree'` / `"empty-merkle-tree"`), non-32-byte leaves, or out-of-range indices (`'merkle index out of range'` / `"merkle-index-out-of-range"`); verifiers return `false` deterministically on any bound or hash mismatch.

### F. Composability & Interface Boundary

Outputs `(root, noteCount)` anchor into `InventoryManifest` (Java) and `BatchManifest` / `BatchManifestVc` (Rust TrustLog & VCDM), while `verifyMerkle` gates both 3-of-3 signature issuance/verification (Chapter 4) and `verify_and_spend_vp` (Chapter 12).

---

## Chapter 3: Finite Field Arithmetic over $\mathbb{F}_{2^8}$ (`0x11b`) & Bound Shamir Secret Sharing

### A. Purpose & System Role

Protects encrypted identity vaults at rest (`node/identity-vault.js`) using an AES-256-GCM Data Encryption Key (DEK) split into $(t, n)$ Shamir shares over $\mathbb{F}_{2^8}$ and cryptographically bound to enrolled factor public keys and ciphertext digests (`boundEncrypt` / `boundDecrypt`).

### B. Formal Mathematical Definition

- **Field $\mathbb{F}_{2^8}$:** Elements are polynomials of degree $\le 7$ over $\mathbb{F}_2$ represented as bytes $a \in [0, 255]$ modulo the AES/Rijndael irreducible polynomial:
  $$P(x) = x^8 + x^4 + x^3 + x + 1 \quad (\texttt{0x11b})$$
  Addition is bitwise XOR ($a \oplus b$); additive inverse is identity ($-a = a$); multiplicative inverse for $a \ne 0$ uses Fermat's Little Theorem $a^{-1} = a^{254} \in \mathbb{F}_{2^8}$ via repeated squaring (`pow(a, 254)`).
- **Polynomial Share Generation (`split`):** For each secret byte $s_j \in \mathbb{F}_{2^8}$ ($j \in [0, |K|)$), sample random coefficients $a_1, \dots, a_{t-1} \xleftarrow{\$} \mathbb{F}_{2^8}$, form $f_j(X) = s_j \oplus \bigoplus_{m=1}^{t-1} a_m X^m$, and evaluate share $i$ at coordinate $x_i = i + 1 \in \{1, \dots, n\}$ ($n \le 255$).
- **Lagrange Recovery at $X = 0$ (`combine`):** Given $k \ge t$ shares $\{(x_i, y_{i,j})\}$ with strictly distinct nonzero $x_i \in [1, 255]$:
  $$s_j = \bigoplus_{i=1}^k y_{i,j} \cdot \prod_{m \ne i} \frac{x_m}{x_m \oplus x_i} \quad (\text{in } \mathbb{F}_{2^8})$$
- **Bound Share Signature Digest (`bound-shamir.js`):** With domain `CONTEXT = "TORN-NOTE/share/v1"`:
  $$C_{\text{env}} = \mathrm{SHA\text{-}256}(\text{CONTEXT} \parallel \text{iv} \parallel \text{ct} \parallel \text{tag}), \quad |\text{iv}| = 12, |\text{tag}| = 16$$
  $$D_{\text{share}} = \mathrm{SHA\text{-}256}(\text{CONTEXT} \parallel \text{shareId} \parallel [\text{index}] \parallel [x] \parallel \mathrm{SHA\text{-}256}(y) \parallel C_{\text{env}})$$

### C. Security Properties & Invariants

| Lean Theorem | File | Guarantee |
|---|---|---|
| `gfMul_comm`, `gfMul_assoc`, `gfMul_xor_left`, `gfMul_inv_cancel` | [`lean/TornNoteFormal/ShamirGF256.lean`](../../lean/TornNoteFormal/ShamirGF256.lean) | Verifies exact `BitVec 8` field axioms modulo `0x11b` (`a * gfInv a = 1` for $a \ne 0$) via `bv_decide` LRAT SAT proofs |
| `shamir_two_share_reconstruct` | [`lean/TornNoteFormal/ShamirGF256.lean`](../../lean/TornNoteFormal/ShamirGF256.lean) | Proves exact 2-share Lagrange recovery over any `ShamirField` |
| `shamir_single_share_perfect_secrecy`, `shamir_two_of_three_perfect_secrecy` | [`lean/TornNoteFormal/ShamirGF256.lean`](../../lean/TornNoteFormal/ShamirGF256.lean) | Any $t-1$ shares ($t \in \{2,3\}$) with distinct nonzero $x$ match every candidate secret $s' \in F$ (zero entropy leakage) |
| `admitAll_sound` | [`lean/TornNoteFormal/ShamirGF256.lean`](../../lean/TornNoteFormal/ShamirGF256.lean) | `boundDecrypt` admits only enrolled (`factorRefs`), signature-verified shares with distinct nonzero $x$ and distinct `index` |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Lean 4** | `gfMulBV`, `gfMul`, `gfInv`, `ShamirField UInt8`, `evalPoly`, `lagrangeCombine`, `admitStep`, `admitAll` | [`lean/TornNoteFormal/ShamirGF256.lean`](../../lean/TornNoteFormal/ShamirGF256.lean) |
| **Node.js (Field/SSS)** | `mul`, `pow`, `inv`, `split`, `combine` | [`node/shamir.js`](../../implementations/node/shamir.js) |
| **Node.js (Bound Vault)** | `boundEncrypt`, `signShare`, `boundDecrypt`, `cipherHash`, `digestFor` | [`node/bound-shamir.js`](../../implementations/node/bound-shamir.js), [`node/identity-vault.js`](../../implementations/node/identity-vault.js) |

### E. Operational Contract

- **Bounds:** `2 <= threshold <= count <= 255`; AES-GCM requires `iv.length === 12`, `tag.length === 16`, canonical base64 round-trip equality (`y.toString('base64') === p.y`), and $y$ length `32` bytes for a 256-bit DEK.
- **Anti-Sybil & Anti-Substitution Rules:** `boundDecrypt` looks up public keys **solely** in the separately persisted `factorRefs` registry (ignoring presenter-supplied keys if mismatched), enforces `seenX` and `seenIndex` uniqueness, and skips invalid presentations cleanly, returning `{ ok: false, reason: 'insufficient-signed-shares' }` or `'reconstruction-failed'` (and zeroing `dataKey` / `key` buffers in `finally`).
- **Scope & Operational Hygiene:** `boundDecrypt` reconstructs an AES-256-GCM DEK in memory—it is **not** FROST threshold signing and must not share `shareId` values across envelopes. Production deployments must rate-limit failed presentations and use synthetic records (`subjectId: "test-subject-001"`) exclusively in tests.

### F. Composability & Interface Boundary

Enrolled custody factors (`ed25519` or `p256`) sign $D_{\text{share}}$ over separate devices to recover the AES-GCM key shielding sensitive vault payloads or off-device note seeds (`A_i`, `B_i`).

---

## Chapter 4: 3-of-3 Split-Custody Key Homomorphism & Subset Insufficiency

### A. Purpose & System Role

Separates long-lived account identity (`master`) from pre-issued note custody factors (`A_i`, `B_i`) so compromising fewer than 3 factors—or compromising `master` and fabricating rogue keypairs `(skA', skB')`—grants zero valid authorization capability.

### B. Formal Mathematical Definition

- **Current 3-Signature Construction:** Let $\mathsf{Sign}$ be Ed25519 or ECDSA P-256 over message digest $D$:
  $$\Sigma = (\sigma_M, \sigma_A, \sigma_B) = \big(\mathsf{Sign}(\mathrm{sk}_M, D),\; \mathsf{Sign}(\mathrm{sk}_{A,i}, D),\; \mathsf{Sign}(\mathrm{sk}_{B,i}, D)\big)$$
  Verification accepts iff $\mathrm{spent} = \mathrm{false}$, $\mathsf{verifyMerkle}(L_i, \pi, R, N, i) = \mathrm{true}$, and $\bigwedge_{j \in \{M, A, B\}} \mathsf{Verify}(\mathrm{pk}_j, D, \sigma_j) = \mathrm{true}$.
- **Single-Signature Lifecycle Property:** Each $(sk_{A,i}, sk_{B,i})$ signs **at most one** transaction in its lifetime before note $i$ is consumed, preventing multi-signature ECDSA nonce-reuse/biased-nonce attacks against factor keys.
- **Additive Threshold Scaffolding (`GroupModule`):** For future Schnorr/FROST aggregation over a commutative $\mathbb{Z}$-module $(G, +)$ with base point $G_0$ and scalar ring $R$:
  $$X = x G_0,\; Z_A = z_A G_0,\; Z_B = z_B G_0,\; s = x + z_A + z_B \implies s G_0 = X + Z_A + Z_B$$

### C. Security Properties & Invariants

| Lean Theorem | File | Guarantee |
|---|---|---|
| `verifyCore_complete` | [`lean/TornNoteFormal/Authorization.lean`](../../lean/TornNoteFormal/Authorization.lean) | Honestly issued, unspent notes with all 3 valid signatures always verify (`= true`) |
| `strict_subset_insufficiency` | [`lean/TornNoteFormal/Authorization.lean`](../../lean/TornNoteFormal/Authorization.lean) | Under `EUFCMA`, if any strict subset of `{M, A, B}` is compromised (covering all 7 strict subsets $\emptyset, \{M\}, \{A\}, \{B\}, \{M,A\}, \{M,B\}, \{A,B\}$), verifier outputs `false` |
| `no_out_of_inventory_fabrication` | [`lean/TornNoteFormal/Authorization.lean`](../../lean/TornNoteFormal/Authorization.lean) | Under `EUFCMA` + `CollisionResistant`, even if `pkMaster` is compromised and `(pkA', pkB')` are attacker-chosen, uncompromised `trustedIssuerPk` rejects any note outside `issuedNotes` |
| `scaffolding_key_homomorphism` | [`lean/TornNoteFormal/Authorization.lean`](../../lean/TornNoteFormal/Authorization.lean) | Formal proof of $sG_0 = X + Z_A + Z_B$ |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Lean 4** | `CryptoSpec`, `EUFCMA`, `CollisionResistant`, `verifyCore`, `GroupModule`, `scaffolding_key_homomorphism` | [`lean/TornNoteFormal/Authorization.lean`](../../lean/TornNoteFormal/Authorization.lean) |
| **Java** | `TornNote.keys`, `authorize`, `authorizeAvailable`, `verifyAuthorization`, `authorizeBound`, `verifyBoundAuthorization`, `SignatureSet` | [`java/src/main/java/io/tornnote/TornNote.java`](../../implementations/java/src/main/java/io/tornnote/TornNote.java) |
| **Node.js** | `keyPair`, `authorize`, `verifyAuthorization`, `sign`, `verify` | [`node/index.js`](../../implementations/node/index.js) |

### E. Operational Contract

- **Preconditions:** Valid issuer-committed `(root, noteCount)` manifest; all three signing factors available for `authorize` (`authorizeBound` throws `IllegalArgumentException("all-three-keys-required")` if any is `null`; `authorize` throws `SecurityException("note-not-in-inventory")` on failed Merkle check).
- **Outputs:** `SignatureSet(master, a, b)` (192 bytes for Ed25519, ~214 bytes DER for P-256).

### F. Composability & Interface Boundary

Consumes Merkle inclusion verification (Chapter 2) and signs canonical transaction digests produced by Chapter 5; outputs feed into Verifier Spend State Transitions (Chapter 7).

---

## Chapter 5: Canonical Transaction Envelope & Domain Separation

### A. Purpose & System Role

Prevents "blind signing", payload reordering malleability, cross-protocol signature replay between legacy and V1 profiles, and splicing of a valid transaction digest from note $i$ onto note $j$ or inventory $R'$.

### B. Formal Mathematical Definition

- **Core / Legacy Profile (`txDigest` / `TornNote.digest`):**
  $$D_{\mathrm{core}} = \mathrm{SHA\text{-}256}\big(\mathsf{encodeTuple}([\texttt{"TORN-NOTE/tx/v1"}, R, \mathrm{id}_i, \mathrm{pk}_{A,i}, \mathrm{pk}_{B,i}, \mathrm{txBytes}])\big)$$
- **V1 Transaction Envelope (`TransactionEnvelopeV1`):** Fixed-schema fields validated non-blank, NUL-free, Unicode-NFC, regex `[a-z][a-z0-9_]{0,63}` payload keys sorted via `TreeMap`, encoded with `DataOutputStream` (`int` version `1`, `writeText`/`writeBytes`, `long` epoch millis):
  $$H_{\mathrm{tx}} = \mathrm{SHA\text{-}256}\big(\texttt{"TORN-NOTE/transaction/v1\textbackslash 0"} \parallel B_{\mathrm{tx}}\big)$$
  $$\mathrm{idempotencyKey} = \texttt{"tn1\_"} \parallel \mathrm{Base64UrlNoPad}\big(\mathrm{SHA\text{-}256}(\texttt{"TORN-NOTE/idempotency-key/v1\textbackslash 0"} \parallel \mathsf{BE}_{32}(|\mathrm{tenant}|) \parallel \mathrm{tenant} \parallel \mathsf{BE}_{32}(|\mathrm{txnId}|) \parallel \mathrm{txnId})\big)$$
- **V1 Note-Authorization Envelope (`NoteAuthorizationEnvelopeV1`):** Binds $H_{\mathrm{tx}}$ to `(inventoryId, manifestRoot, noteId, pkM, pkA, pkB)` into $D_{\mathrm{note}} = \mathrm{SHA\text{-}256}(\texttt{"TORN-NOTE/note-authorization/v1\textbackslash 0"} \parallel B_{\mathrm{note}})$.
- **V1 Bound Authorization Digest (`TornNote.boundAuthorizationDigest`):**
  $$D_{\mathrm{bound}} = \mathrm{SHA\text{-}256}\big(\texttt{"TORN-NOTE/bound-authorization/v1\textbackslash 0"} \parallel \mathsf{encodeTuple}([R, \mathrm{id}_i, \mathrm{pk}_{A,i}, \mathrm{pk}_{B,i}, D_{\mathrm{note}}])\big)$$
- **Canonical JSON Subset (`zk/reference.js`):** Recursively sorts enumerable plain-object keys and rejects `NaN`, `Infinity`, unsafe integers, sparse arrays, getters/setters, `undefined`, symbols, and reference cycles.

### C. Security Properties & Invariants

| Lean Theorem | File | Guarantee |
|---|---|---|
| `exact_action_binding_legacy` | [`lean/TornNoteFormal/Authorization.lean`](../../lean/TornNoteFormal/Authorization.lean) | Under `EUFCMA` + `CollisionResistant`, signatures valid for `tx₁` cannot verify for `tx₂ ≠ tx₁` |
| `legacy_and_bound_domain_separated` | [`lean/TornNoteFormal/Authorization.lean`](../../lean/TornNoteFormal/Authorization.lean) | Length-prefixed `legacyAuthMessage` and `boundAuthMessage` are disjoint (`≠`) because element 0 differs (`"TORN-NOTE/tx/v1"` vs `"TORN-NOTE/bound-authorization/v1\0"`) |
| `v1_prevents_note_splicing` | [`lean/TornNoteFormal/Authorization.lean`](../../lean/TornNoteFormal/Authorization.lean) | Equal `noteAuthDigestPreimage` under `CollisionResistant` forces identical `(noteId, pkA, pkB)` |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Lean 4** | `legacyAuthMessage`, `noteAuthDigestPreimage`, `boundAuthMessage`, `manifestMessage` | [`lean/TornNoteFormal/Authorization.lean`](../../lean/TornNoteFormal/Authorization.lean) |
| **Java** | `TransactionEnvelopeV1`, `NoteAuthorizationEnvelopeV1`, `TornNote.digest`, `TornNote.boundAuthorizationDigest`, `InventoryManifest` | [`TransactionEnvelopeV1.java`](../../implementations/java/business-identity-wallet/src/main/java/io/tornnote/wallet/TransactionEnvelopeV1.java), [`NoteAuthorizationEnvelopeV1.java`](../../implementations/java/business-identity-wallet/src/main/java/io/tornnote/wallet/NoteAuthorizationEnvelopeV1.java) |
| **Node.js** | `txDigest`, `boundAuthorizationDigest` | [`node/index.js`](../../implementations/node/index.js) |
| **ZK Ref (JS)** | `canonicalTransactionBytes`, `transactionDigest` | [`zk/reference.js`](../../zk/reference.js) |

### E. Operational Contract

- **No Blind Signing & WebAuthn WYSIWYS Boundary:** Wallet devices independently verify `NoteAuthorizationEnvelopeV1.matches(transaction)` and `matches(manifest, publicNote, identityKey)` before signing `D_bound`, throwing `SecurityException("note-authorization-envelope-mismatch")` on mismatch; `AuthorizationVerifier.verifyBound` independently reconstructs `TransactionEnvelopeV1` and verifies `isValidAt(clock.instant())`, rejecting expired/future transactions with `"transaction-expired-or-not-yet-valid"`. `YubicoWebAuthnAssertionEngine` binds step-up passkey challenges with `UserVerificationRequirement.REQUIRED`, exact origin allowlists, and stable `sid` session identity, noting that standard WebAuthn authenticators do not independently render trusted transaction displays (no implicit WYSIWYS).
- **NUL-Byte Fix:** `TransactionEnvelopeV1.idempotencyKey()` uses `"\0"` (`0x00`), matching `DIGEST_DOMAIN` and golden vector `walletV1.idempotencyKey`.

### F. Composability & Interface Boundary

Supplies authoritative digests (`H_tx`, `D_note`, `D_bound`, `txDigest`) to signing factors (Chapter 4), WebAuthn challenges (Chapter 7), and outer VC/VP settlement (Chapter 12).

---

## Chapter 6: Zero-Knowledge Circuit Relation over BabyJubJub & Poseidon

### A. Purpose & System Role

Enables privacy-preserving proof of note ownership and batch membership without revealing `(noteId, X, Z_A, Z_B, r, idx)`, while exposing a deterministic, `batch_id`-scoped nullifier $\eta$ that forces identical nullifier collisions if the same note is double-spent across distinct transactions.

### B. Formal Mathematical Definition

Operating over the BN254 scalar field $\mathbb{F}_p$ and BabyJubjub prime subgroup of order $\ell_{\mathrm{BJ}} = 2736030358979909402780800718157159386076813972158567259200215660948447373041$:

- **Public Inputs (4):** $(\mathrm{root}, \texttt{batch\_id}, \eta, D_{\mathrm{tx}}) \in \mathbb{F}_p^4$.
- **Private Witness (22 signals for depth $d=8$):** $(x, z_A, z_B, \mathrm{noteId}, r, \mathrm{siblings}[8], \mathrm{pathBits}[8], \mathrm{messageHash})$.
- **Circuit Constraints (`TornNote(8)`):**
  1. **Scalar Range & Non-Zero Guard (`ValidBabyJubScalar`):** For $s \in \{x, z_A, z_B\}$, enforce `IsZero()(s) === 0`, decompose $s$ into 253 bits (`Num2Bits(253)`), and enforce $s \le \ell_{\mathrm{BJ}} - 1$ via `CompConstant`, locking $0 < s < \ell_{\mathrm{BJ}}$.
  2. **Subgroup Key Derivation:** `BabyPbk` computes $X = x \cdot B_8$, $Z_A = z_A \cdot B_8$, $Z_B = z_B \cdot B_8$ in-circuit (no unconstrained point inputs).
  3. **Domain-Separated Commitment & Poseidon Merkle Path (`depth = 8`):**
     $$L = \mathrm{Poseidon}_9(1, \mathrm{noteId}, X_x, X_y, Z_{Ax}, Z_{Ay}, Z_{Bx}, Z_{By}, r)$$
     For each $i \in \{0, \dots, 7\}$: $b_i (b_i - 1) === 0$, $\mathrm{left}_i = \mathrm{cur}_i + b_i(\mathrm{sib}_i - \mathrm{cur}_i)$, $\mathrm{right}_i = \mathrm{sib}_i + b_i(\mathrm{cur}_i - \mathrm{sib}_i)$, $\mathrm{cur}_{i+1} = \mathrm{Poseidon}_2(\mathrm{left}_i, \mathrm{right}_i)$, with $\mathrm{cur}_8 === \mathrm{root}$.
  4. **Batch-Bound Nullifier & Tx Digest:**
     $$K_N = \mathrm{Poseidon}_4(2, x, z_A, z_B), \qquad \eta = \mathrm{Poseidon}_4(3, K_N, \mathrm{noteId}, \texttt{batch\_id}) === \mathrm{nullifier}$$
     $$D_{\mathrm{tx}} = \mathrm{Poseidon}_5(5, \mathrm{root}, \texttt{batch\_id}, \eta, \mathrm{messageHash}) === \mathrm{txDigest}$$

- **SHA-256 + P-256 Reference Companion (`zk/reference.js`):** Computes length-prefixed SHA-256 twins (`TORN-LEAF/v2`, `TORN-MERKLE-NODE/v2`, `TORN-NULLIFIER-KEY/v2`, `TORN-NULLIFIER/v2` with `batchId`, `TORN-TX/v2` with `batchId`) plus `EMPTY_LEAF` padded trees (`verifyMerkle` strict bounds).

### C. Security Properties & Invariants

| Lean Theorem | File | Guarantee |
|---|---|---|
| `boolean_constraint_iff`, `selector_sound`, `selector_malleable_without_boolean_constraint` | [`lean/TornNoteFormal/Merkle.lean`](../../lean/TornNoteFormal/Merkle.lean) | Proves $b(b-1)=0 \iff b \in \{0,1\}$; proves $b=2$ forges non-leaf combinations when omitted |
| `nullifier_independent_of_transaction`, `same_note_distinct_tx_same_nullifier` | [`lean/TornNoteFormal/ZKRelation.lean`](../../lean/TornNoteFormal/ZKRelation.lean) | Two distinct transactions on the same note and `batchId` emit identical $\eta$ |
| `nullifier_uniquely_binds_note_secrets` | [`lean/TornNoteFormal/ZKRelation.lean`](../../lean/TornNoteFormal/ZKRelation.lean) | Under injective `hashNullKey` and `hashNullifier`, equal $\eta$ uniquely binds $(x, z_A, z_B, \mathrm{noteId}, \mathrm{batchId})$ |
| `no_scalar_alias_below_suborder`, `circom_rejects_zero_scalar`, `strict_rejects_zero_scalar` | [`lean/TornNoteFormal/ZKRelation.lean`](../../lean/TornNoteFormal/ZKRelation.lean) | Eliminates scalar aliasing and guarantees rejection of $s = 0$ (identity point) |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Circom 2.2.3** | `ValidBabyJubScalar`, `PrivateMerkleMembership(depth)`, `TornNote(8)` | [`zk/circuit/TornNote.circom`](../../zk/circuit/TornNote.circom) |
| **Lean 4** | `ZKConfig`, `ZKWitness`, `ZKPublicStatement`, `zkNullifier`, `zkRelation`, `circomScalarValid`, `babyJubSubOrder` | [`lean/TornNoteFormal/ZKRelation.lean`](../../lean/TornNoteFormal/ZKRelation.lean) |
| **ZK Ref (JS)** | `hashLeaf`, `deriveNullifierKey`, `deriveNullifier`, `transactionDigest`, `publicPoint`, `relation`, `buildPublicStatement`, `NullifierSet` | [`zk/reference.js`](../../zk/reference.js) |

### E. Operational Contract

- **Compiled Constraint Footprint (`circom --inspect --sanity_check 2`):** `308` template instances, `16,671` non-linear constraints, `4,944` linear constraints, `4` public inputs, `22` private inputs, `21,622` wires.
- **Note on Cryptographic Suite Boundary:** `TornNote.circom` (BN254 Poseidon + BabyJubjub) and `zk/reference.js` (SHA-256 + P-256) satisfy the **same** abstract `ZKConfig` relation in `ZKRelation.lean` while instantiating distinct algebraic primitives; `TornNote.circom` assumes depth $d=8$ ($256$-leaf capacity).
- **Privacy Caveats & Proving Assumptions:** Proof hiding guarantees witness privacy only—anonymity depends on eligible active notes (not raw tree capacity), and timing, amounts, metadata, and root reuse can correlate spends. Production Groth16 deployments must also undergo trusted-setup and malicious-prover soundness reviews.

### F. Composability & Interface Boundary

Outputs the public statement `(root, batch_id, eta, txDigest)` (and SNARK witness/proof) directly to the Sharded Nullifier Registry (Chapter 11) and `InnerTornNoteProof` (Chapter 12).

---

## Chapter 7: Verifier-Side Single-Use Spend State Machine

### A. Purpose & System Role

Cryptographic proofs and signatures alone cannot prevent replay or concurrent double-spends. The verifier-side spend state machine enforces linearizable at-most-once note consumption (`commitCount k <= 1`) across concurrent WebAuthn challenges, crashes, retries, and outbox dispatches.

### B. Formal Mathematical Definition

Let $\mathcal{K}_{\mathrm{ch}}$ be challenge IDs, $\mathcal{K}_{\mathrm{sp}}$ be spend keys (`tenantId || ":" || inventoryId || ":" || b64url(noteId)`), and $\mathcal{K}_{\mathrm{ik}}$ be idempotency keys (`tn1_...`). Define store state:

$$\Sigma = (\text{challenges} : \mathcal{K}_{\mathrm{ch}} \rightharpoonup (\text{PendingChallenge} \times \mathcal{Q}),\; \text{spentNotes} : \mathcal{K}_{\mathrm{sp}} \to \mathbb{B},\; \text{outbox} : \mathcal{K}_{\mathrm{ik}} \rightharpoonup \text{OutboxEntry},\; \text{commitCount} : \mathcal{K}_{\mathrm{sp}} \to \mathbb{N})$$

where $\mathcal{Q} = \{\mathrm{pending}, \mathrm{verifying}, \mathrm{consumed}, \mathrm{invalid}, \mathrm{expired}\}$.

```mermaid
stateDiagram-v2
    [*] --> pending: create(cid, tenant, subject, session, expiresAt)
    pending --> verifying: claimOk(valid session, before expiresAt)
    pending --> expired: claimExpired(at or after expiresAt)
    pending --> invalid: invalidate(cid)
    verifying --> consumed: commitOk(unspent and no outbox)
    verifying --> invalid: commitReject or invalidate
    consumed --> [*]
    invalid --> [*]
    expired --> [*]
```

### C. Security Properties & Invariants

| Lean Theorem / Definition | File | Guarantee |
|---|---|---|
| `StoreInvariant`, `init_invariant`, `step_preserves_invariant` | [`lean/TornNoteFormal/SpendStateMachine.lean`](../../lean/TornNoteFormal/SpendStateMachine.lean) | Inductive step preservation for all 6 transition constructors (`create`, `claimOk`, `claimExpired`, `commitOk`, `commitReject`, `invalidate`) |
| `reachable_store_invariant` | [`lean/TornNoteFormal/SpendStateMachine.lean`](../../lean/TornNoteFormal/SpendStateMachine.lean) | Across every reachable trace: $\forall k,\, \mathrm{commitCount}(k) \le 1$, $\mathrm{spentNotes}(k) = \mathrm{true} \iff \mathrm{commitCount}(k) = 1$, and $\forall ik\, ob,\, \mathrm{outbox}(ik) = \mathrm{some}(ob) \implies \mathrm{spentNotes}(ob.\mathrm{spendKey}) = \mathrm{true}$ |
| `terminal_state_immutable` | [`lean/TornNoteFormal/SpendStateMachine.lean`](../../lean/TornNoteFormal/SpendStateMachine.lean) | States `consumed`, `invalid`, and `expired` never transition again |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Lean 4** | `ChallengeState`, `PendingChallenge`, `StoreState`, `Step`, `Reachable`, `reachable_store_invariant`, `terminal_state_immutable` | [`lean/TornNoteFormal/SpendStateMachine.lean`](../../lean/TornNoteFormal/SpendStateMachine.lean) |
| **Java (Interface/Mem)** | `BoundAuthorizationStore`, `PendingAssertion`, `OutboxCommand`, `BoundAuthorizationStore.InMemory` | [`BoundAuthorizationStore.java`](../../implementations/java/business-identity-wallet/src/main/java/io/tornnote/wallet/BoundAuthorizationStore.java) |
| **Java (Service/Mongo)** | `WebAuthnBoundAuthorizationService`, `MongoBoundAuthorizationStore` | [`WebAuthnBoundAuthorizationService.java`](../../implementations/java/business-identity-wallet/src/main/java/io/tornnote/wallet/WebAuthnBoundAuthorizationService.java) |
| **ZK Ref (JS)** | `NullifierSet.consumeAtomically`, `NullifierSet.has` | [`zk/reference.js`](../../zk/reference.js) |

### E. Operational Contract

- **Session/Tenant Binding:** `claim` transitions `PENDING -> VERIFYING` iff `(tenantId, subjectId, sessionId)` match the stored `PendingAssertion` and `now < expiresAt`. Unrelated sessions cannot hijack or expire an active challenge.
- **Transactional Commit & Rollback:** Production `BoundAuthorizationStore` implementations must execute `VERIFYING -> CONSUMED`, unique `spendNotes` insertion, and `outbox` insertion atomically in one transaction. A crash after DB commit triggers outbox retry with the same stable `idempotencyKey` (`tn1_...`) and **never** releases the spend key (`spendKey` / `eta`) for a different transaction. In `zk/reference.js`, `NullifierSet.consumeAtomically(nullifier, commit)` deletes the inserted nullifier if `commit()` throws.

### F. Composability & Interface Boundary

Guards both the WebAuthn single-verifier flow (`AuthorizationVerifier` / `WebAuthnBoundAuthorizationService`) and serves as the abstract correctness template for per-shard atomic nullifiers in Chapter 11.

---

## Chapter 8: Append-Only Transparency Log & C2SP Merkle Tiles (`LogCRHF`)

### A. Purpose & System Role

Provides a cryptographically verifiable, CDN-cacheable append-only Merkle log (`RFC 6962` / `C2SP tlog-tiles`) anchoring all Tier 0 delegations, Tier 1 batch manifests, Tier 0 revocations, and Tier 2 shard spend-batch roots without global smart-contract VM execution.

### B. Formal Mathematical Definition

Let $\mathcal{H} = \mathbb{B}^{32}$. Under pinned `LogCRHF`:
$$H_{\mathrm{leaf}}(p) = \mathrm{SHA\text{-}256}(\texttt{0x00} \parallel p), \qquad H_{\mathrm{node}}(u, v) = \mathrm{SHA\text{-}256}(\texttt{0x01} \parallel u \parallel v)$$
For $n \ge 2$, define $\mathsf{largestPow2Lt}(n) = 2^{\lfloor \log_2(n-1) \rfloor}$ (strictly $< n$ and $n \le 2 \cdot \mathsf{largestPow2Lt}(n)$). The RFC 6962 tree root over leaf hashes $D[0..n]$ is:
$$\mathsf{tlogRoot}(D[0..n]) = \begin{cases} \text{none} & n = 0 \\ D[0] & n = 1 \\ H_{\mathrm{node}}\big(\mathsf{tlogRoot}(D[0..k]),\; \mathsf{tlogRoot}(D[k..n])\big) & n \ge 2,\; k = \mathsf{largestPow2Lt}(n) \end{cases}$$
- **Inclusion Proof (`PATH(m, D[0..n])`):** Recursively selects the complementary subtree root on split $k = \mathsf{largestPow2Lt}(n)$.
- **Consistency Proof (`SUBPROOF(m, D[0..n], b)`):** For $1 \le m \le n$, proves $D[0..m]$ (with root $r_1$) is an exact prefix of $D[0..n]$ (with root $r_2$).
- **C2SP Merkle Tiles:** With `TILE_HEIGHT = 8` and `TILE_WIDTH = 256`, tile at level $L \ge 0$ and tile index $N \ge 0$ maps to `tile/<L>/<encoded_N>[.p/<W>]` (e.g., `tile/0/000`, `tile/0/x001/234`, `tile/0/000.p/2`), returning $W \in [1, 256]$ contiguous 32-byte subtree roots of size $2^{8L}$ leaves each.

### C. Security Properties & Invariants

| Lean Theorem / Definition | File | Guarantee |
|---|---|---|
| `LogCRHF` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | Hypothesis bundle: `leaf_inj`, `node_inj`, and `disjoint` ($\forall x\, l\, r,\, \text{hashLeaf } x \ne \text{hashNode } l\, r$) |
| `largestPow2Lt_bounds`, `largestPow2Lt_between` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | Bounds $1 \le k < n \le 2k$ and invariance on $k < n_1 \le n_2$ |
| `tlogRoot_some_iff_nonempty`, `tlogRoot_injective_same_len` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | Under `LogCRHF`, equal-length logs with equal `tlogRoot` are identical entry-by-entry |
| `consistency_proof_sound` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | Any verified `verifyCProof` between $(n_1, r_1)$ and $(n_2, r_2)$ forces $xs \prec ys$ (exact prefix match $\forall i < n_1$) |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Lean 4** | `LogCRHF`, `largestPow2Lt`, `tlogRoot`, `CProof`, `verifyCProof`, `consistency_proof_sound` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) |
| **Rust** | `hash_leaf`, `hash_node`, `largest_pow2_lt`, `tlog_root`, `prove_inclusion`, `verify_inclusion`, `prove_consistency`, `verify_consistency`, `tile_path`, `compute_tile` | [`rust/trust-log/src/merkle.rs`](../../rust/trust-log/src/merkle.rs) |

### E. Operational Contract

- **Deterministic Errors (`MerkleError`):** `EmptyLog`, `IndexOutOfBounds { index, size }`, `InvalidTreeSizes { old_size, new_size }`, `InvalidInclusionProof`, `InvalidConsistencyProof`, `InvalidTile { level, index, partial }`.
- **HTTP Tile Endpoint (`rust/trust-log/src/server.rs`):** `GET /tile/{level}/{index}` and `GET /tile/{level}/{index}.p/{width}` return raw concatenated 32-byte node hashes (`200 OK`) or JSON `400`/`404`.

### F. Composability & Interface Boundary

Provides authenticated tree state and consistency proofs for Witnesses (Chapter 9) and inclusion paths inside RFC 9942 COSE Receipts (Chapter 10).

---

## Chapter 9: Byzantine Witness Quorum & Anti-Equivocation Protocol

### A. Purpose & System Role

Replaces Proof-of-Work / Proof-of-Stake consensus for log ordering with a federated pool of $n$ independent C2SP witnesses. Guarantees that even if up to $f$ witnesses are Byzantine, any two accepted checkpoints lie on one unique append-only prefix.

### B. Formal Mathematical Definition

Let $W$ be the configured witness set of size $|W| = n$, $B \subseteq W$ with $|B| \le f$ be Byzantine witnesses, and $Q_1, Q_2 \subseteq W$ be duplicate-free accepted quorums of size $\ge k$.

- **Quorum Intersection Condition:**
  $$2k > n + f$$
  Since $|Q_1| + |Q_2| \ge 2k > n + f \ge |W| + |B|$, the pigeonhole principle forces $\exists w \in (Q_1 \cap Q_2) \setminus B$.
- **Checkpoint & Cosignature Signing Layout:**
  $$\text{CheckpointBytes} = \texttt{"TORN-TRUSTLOG/checkpoint/v1\textbackslash 0"} \parallel \mathsf{encodePart}(\text{origin}) \parallel \mathrm{BE}_{64}(\text{tree\_size}) \parallel \text{root\_hash} \parallel \mathrm{BE}_{64}(\text{timestamp\_ms})$$
  $$\text{CosignBytes} = \texttt{"TORN-TRUSTLOG/cosign/v1\textbackslash 0"} \parallel \text{CheckpointBytes} \parallel \mathrm{BE}_{64}(\text{witness\_ts\_ms})$$
- **Freshness Bound:** A verifier at local time $t_{\mathrm{now}}$ accepts a checkpoint only if $\text{timestamp\_ms} + \text{max\_checkpoint\_age\_ms} \ge t_{\mathrm{now}}$.

### C. Security Properties & Invariants

| Lean Theorem | File | Guarantee |
|---|---|---|
| `quorum_honest_intersection` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | If $Q_1, Q_2 \subseteq W$ are `Nodup`, $|B| \le f$, and $|Q_1| + |Q_2| > |W| + f$, then $\exists w \in Q_1 \cap Q_2 \land w \notin B$ |
| `witness_quorum_anti_equivocation` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | Under $2k > n + f$, any two $k$-of-$n$ witnessed checkpoints $(n_1, r_1), (n_2, r_2)$ satisfy $\text{Consistent}(c_1, c_2) \lor \text{Consistent}(c_2, c_1)$ |
| `two_k_gt_n_insufficient_with_one_byzantine` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | Counterexample (`n=3, k=2, f=1`): $2k = 4 > 3$, yet $Q_1 = [0, 2]$ and $Q_2 = [1, 2]$ intersect solely at Byzantine witness `2` |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Lean 4** | `quorum_honest_intersection`, `witness_quorum_anti_equivocation`, `two_k_gt_n_insufficient_with_one_byzantine` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) |
| **Rust** | `Checkpoint`, `WitnessInfo`, `WitnessCosignature`, `WitnessPolicy`, `WitnessPolicy::validate`, `Witness`, `Witness::add_checkpoint`, `verify_witness_quorum` | [`rust/trust-log/src/witness.rs`](../../rust/trust-log/src/witness.rs) |

### E. Operational Contract

- **Policy Validation:** `WitnessPolicy::validate` rejects duplicate witness IDs/keys, invalid Ed25519 keys (`InvalidPolicy`), and `2 * quorum_k <= n + max_byzantine_f` (`InsufficientByzantineQuorum { k, n, f }`).
- **`add_checkpoint` Rejection Rules (HTTP `409 Conflict` / `WitnessError::Conflict409`):**
  1. `checkpoint.tree_size == 0`
  2. `old_size != state.last_size`
  3. `checkpoint.tree_size < state.last_size` (rollback)
  4. `checkpoint.tree_size == state.last_size` with `root_hash != state.last_root` or non-empty proof (split-view fork)
  5. `verify_consistency` failure against `(last_size, last_root)`.
- **Verifier Rejection:** Returns `StaleCheckpoint` if expired or `QuorumNotMet` if fewer than `quorum_k` distinct valid cosignatures verify.

### F. Composability & Interface Boundary

Witness co-signatures are embedded inside `VdpInclusionProof` (unprotected `vdp = 396`) of RFC 9942 COSE Receipts (Chapter 10) and verified before accepting any VCDM credential (Chapter 12).

---

## Chapter 10: RFC 9943 Registration Policy & RFC 9942 COSE Receipts

### A. Purpose & System Role

Combines preventive log admission rules (RFC 9943 Registration Policy) with self-contained cryptographic inclusion receipts (`RFC 9942 COSE_Sign1`) so compromised delegates cannot secretly mint excess batches or notes even on an append-only log.

### B. Formal Mathematical Definition

- **Domain-Separated Signed Log Events:**
  - `DelegationCert` (Tier 0 $\to$ Tier 1): `"TORN-TRUSTLOG/delegate/v1\0"` binding `(delegate_id, delegate_pk, max_note_count, max_batches, asset_scope, valid_until_ms, revocation_epoch)`
  - `BatchManifest` (Tier 1 $\to$ Tier 2): `"TORN-TRUSTLOG/batch/v1\0"` binding `(delegate_id, batch_id, batch_seq, note_count, merkle_root)`
  - `RevocationEvent` (Tier 0): `"TORN-TRUSTLOG/revoke/v1\0"` binding `(delegate_id, revocation_epoch, reason)`
  - `SpendBatchAnchor` (Registry): `"TORN-TRUSTLOG/spend-batch-anchor/v1\0"` binding `(registry_id, shard_id, epoch, nullifier_count, nullifier_root, shard_pk)`
- **Deterministic Statement Leaf:** `statement_bytes = CBOR_det(TrustLogEvent)`, hashed as `SHA-256(0x00 || statement_bytes)`.
- **RFC 9942 COSE Receipt (`COSE_Sign1` Tag `18`):**
  - **Protected Header:** `{ 1 (alg): -8 (EdDSA), 4 (kid): origin, 395 (vds): 1 (RFC9162_SHA256) }`
  - **Unprotected Header:** `{ 396 (vdp): VdpInclusionProof { tree_size, leaf_index, inclusion_path, checkpoint, witness_cosignatures } }`
  - **Detached `Sig_structure`:** `["Signature1", protected_bstr, b"", checkpoint.canonical_bytes()]`, signed by `log_signing_key`.

### C. Security Properties & Invariants

| Lean Theorem / Definition | File | Guarantee |
|---|---|---|
| `PolicyAdmittedLog` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | Inductive admission predicate enforcing `hasActiveCert`, `noteCount <= cert.maxNoteCount`, and `issuedBatchCount < cert.maxBatches` |
| `delegation_quota_invariant` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | For every `PolicyAdmittedLog`: `issuedBatchCount <= capBatches` and `issuedNoteCount <= capBatches * capNotes` |
| `unpoliced_log_allows_over_issuance` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) | Counterexample: unpoliced log allows `[.delegate(10,1), .batch(10), .batch(10)]` yielding `20 > 10` |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Lean 4** | `DelegationCert`, `BatchRecord`, `TrustLogEvent`, `PolicyAdmittedLog`, `delegation_quota_invariant`, `unpoliced_log_allows_over_issuance` | [`lean/TornNoteFormal/TrustLog.lean`](../../lean/TornNoteFormal/TrustLog.lean) |
| **Rust (Policy)** | `DelegationCert`, `BatchManifest`, `RevocationEvent`, `SpendBatchAnchor`, `TrustLogEvent`, `RegistrationPolicy` | [`rust/trust-log/src/policy.rs`](../../rust/trust-log/src/policy.rs) |
| **Rust (COSE)** | `COSE_HEADER_VDS` (`395`), `COSE_HEADER_VDP` (`396`), `VDS_RFC9162_SHA256` (`1`), `VdpInclusionProof`, `issue_inclusion_receipt`, `verify_inclusion_receipt` | [`rust/trust-log/src/cose.rs`](../../rust/trust-log/src/cose.rs) |
| **Rust (Service)** | `TrustLog::append_with_witnesses`, `receipt_for_index`, `committed_revocation_receipts` | [`rust/trust-log/src/service.rs`](../../rust/trust-log/src/service.rs) |

### E. Operational Contract

- **Atomic Witnessed Append:** `TrustLog::append_with_witnesses` validates `RegistrationPolicy` on a candidate clone, advances `leaf_hashes`, collects witness cosignatures, and verifies `verify_witness_quorum`; if quorum fails, `leaf_hashes.pop()` rolls back the tree and policy state stays unchanged.
- **Policy Rejections (`PolicyError`):** `ZeroQuotaLimit`, `UnknownDelegate`, `DelegateRevoked`, `DelegationExpired`, `NoteQuotaExceeded`, `BatchQuotaExceeded`, `InvalidBatchSequence`, `DuplicateBatchId`, `NonMonotonicRevocation`, `EmptySpendAnchor`, `NonMonotonicAnchorEpoch`, `ShardKeyMismatch`.

### F. Composability & Interface Boundary

Outputs `(statement_bytes, receipt_cbor)` embedded inside VCDM 2.0 `evidence` (Chapter 12) and persists `SpendBatchAnchor` logs emitted by Chapter 11.

---

## Chapter 11: Deterministic Sharded Nullifier Registry & Periodic Log Anchoring

### A. Purpose & System Role

Partitions online double-spend consensus across $M$ independent shards so spends require zero cross-shard coordination while guaranteeing at-most-once nullifier consumption and periodic audit anchoring into `TrustLog`.

### B. Formal Mathematical Definition

- **Deterministic Shard Routing:** Given 32-byte nullifier $\eta \in \mathbb{B}^{32}$ and shard count $M \ge 1$:
  $$\mathsf{route\_shard}(\eta, M) = \mathrm{u32::from\_be\_bytes}(\eta[0..4]) \bmod M \in \{0, \dots, M-1\}$$
- **Per-Shard Spend State Transition:** Each shard $s$ maintains `shard_epoch : u64`, `records : Map<eta, (Consumed, commit_count, SpendReceipt)>`, and `unanchored_etas : Vec<eta>`:
  $$\mathsf{commit}_s(\eta, D_{\mathrm{tx}}, \text{batch\_id}) = \begin{cases} (\text{insert } \eta \mapsto 1,\; \text{push } \eta,\; \text{signed } \mathrm{SpendReceipt}) & \eta \notin \text{records} \\ \text{return persisted } \mathrm{SpendReceipt} & \eta \in \text{records} \land (D_{\mathrm{tx}}, \text{batch\_id}) \text{ match} \\ \text{Err}(\mathrm{DoubleSpendConflict}) & \eta \in \text{records} \land (D_{\mathrm{tx}}, \text{batch\_id}) \text{ differ} \end{cases}$$
- **Signed Spend Receipt Preimage:**
  $$\texttt{"TORN-NULLIFIER/spend-receipt/v1\textbackslash 0"} \parallel \mathsf{encodePart}(\text{registry\_id}) \parallel \eta \parallel D_{\mathrm{tx}} \parallel \mathsf{encodePart}(\text{batch\_id}) \parallel \mathrm{BE}_{32}(s) \parallel \mathrm{BE}_{64}(\text{epoch}) \parallel \text{shard\_pk}$$
- **Periodic Epoch Anchor (`anchor_spend_batch`):** Over non-empty `unanchored_etas = [\eta_0, ..., \eta_{m-1}]`, compute $\text{nullifier\_root} = \mathsf{tlogRoot}([H_{\mathrm{leaf}}(\eta_0), \dots, H_{\mathrm{leaf}}(\eta_{m-1})])$, sign `SpendBatchAnchor`, append to `TrustLog` via `append_with_witnesses`, and only on success clear `unanchored_etas` and set `shard_epoch := shard_epoch + 1`.

### C. Security Properties & Invariants

| Invariant / Proof Basis | Source | Guarantee |
|---|---|---|
| Single-Spend Mutual Exclusion | [`SpendStateMachine.lean`](../../lean/TornNoteFormal/SpendStateMachine.lean) + [`shard.rs`](../../rust/nullifier-registry/src/shard.rs) | `commit_count(eta) <= 1` across initial spends, retries, and double-spend conflicts |
| Idempotent Retry Safety | [`shard.rs`](../../rust/nullifier-registry/src/shard.rs) | Identical `(eta, tx_digest, batch_id)` retries neither fail nor duplicate entries in `unanchored_etas` |
| Crash-Safe Epoch Advancement | [`shard.rs`](../../rust/nullifier-registry/src/shard.rs) | `shard_epoch` increments and `unanchored_etas` drains **only after** witnessed `TrustLog` commit returns `Ok` |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Rust (Shard)** | `route_shard`, `SpendStatus`, `SpendReceipt`, `NullifierRecord`, `AnchoredSpendBatch`, `NullifierShard` | [`rust/nullifier-registry/src/shard.rs`](../../rust/nullifier-registry/src/shard.rs) |
| **Rust (Registry)** | `NullifierRegistry::new`, `shard_id_for`, `commit`, `anchor_spend_batch` | [`rust/nullifier-registry/src/registry.rs`](../../rust/nullifier-registry/src/registry.rs) |
| **Rust (HTTP)** | `POST /spend`, `GET /nullifiers/{eta_hex}`, `POST /shards/{shard_id}/anchor` | [`rust/nullifier-registry/src/server.rs`](../../rust/nullifier-registry/src/server.rs) |

### E. Operational Contract

- **HTTP Semantics:** `POST /spend` returns `200 OK` (`SpendReceipt` JSON) for new spend or identical retry, **`409 Conflict`** on `DoubleSpendConflict`, and `400 Bad Request` on malformed hex or empty `batch_id`. Direct calls to a shard violating `route_shard(eta, num_shards) == shard_id` fail with `WrongShard`.

### F. Composability & Interface Boundary

Provides the atomic commit backend invoked at Step 7 of `verify_and_spend_vp` (Chapter 12) and feeds `SpendBatchAnchor` roots back into `TrustLog` (Chapters 8 & 10).

---

## Chapter 12: W3C VCDM 2.0 COSE Envelopes & OpenID4VP Settlement Pipeline

### A. Purpose & System Role

Encapsulates Torn Note's 4-tier trust chain and spend authorizations in standards-compliant **W3C VCDM 2.0 COSE** (`application/vc+cose` and `application/vp+cose`) envelopes with OpenID4VP challenge/audience binding and witnessed revocation enforcement.

### B. Formal Mathematical Definition

- **`did:key` Encoding:** For Ed25519 public key $pk \in \mathbb{B}^{32}$:
  $$\mathsf{did\_key}(pk) = \texttt{"did:key:z"} \parallel \mathrm{Base58Btc}(\texttt{[0xed, 0x01]} \parallel pk)$$
- **COSE Envelopes (`coset`, Tagged `COSE_Sign1` Tag `18`):**
  - Protected headers carry `alg = EdDSA (-8)`, `kid = issuer_or_holder_did`, and `content_type`: `"application/vc+cose"` (`DelegationVcPayload`, `BatchManifestVcPayload`) or `"application/vp+cose"` (`AuthorizationVpPayload`).
  - `DelegationVc` (`TornNoteDelegationCredential`) carries `DelegationSubjectClaims` + RFC 9942 `TransparencyLogReceipt` in `evidence`.
  - `BatchManifestVc` (`TornNoteBatchManifestCredential`) carries `BatchManifestSubjectClaims` + RFC 9942 `TransparencyLogReceipt` in `evidence`.
  - `AuthorizationVp` (`TornNoteAuthorizationPresentation`) binds `(holder, nonce, aud, [DelegationVc, BatchManifestVc], InnerTornNoteProof)`.

```mermaid
sequenceDiagram
    participant R as "Tier 0 Root"
    participant TL as "TrustLog + Witnesses"
    participant D as "Tier 1 Delegate"
    participant H as "Holder Wallet"
    participant V as "verify_and_spend_vp"
    participant NR as "NullifierRegistry"

    R->>TL: "DelegationCert (quota bounded)"
    TL-->>R: "RFC 9942 Receipt -> DelegationVc"
    D->>TL: "BatchManifest (merkle_root, seq)"
    TL-->>D: "RFC 9942 Receipt -> BatchManifestVc"
    H->>V: "AuthorizationVp (nonce, aud, VCs, InnerProof)"
    V->>V: "Verify VP + Key Chain + 2k>n+f Receipts + RevocationView + Core Merkle"
    V->>NR: "commit(eta, tx_digest, batch_id)"
    NR-->>V: "SpendReceipt (commit_count <= 1)"
```

### C. Security Properties & Invariants

| Security Check | Enforced Condition | Error on Violation |
|---|---|---|
| OpenID4VP Replay Binding | `vp.nonce == expected_nonce && vp.aud == expected_aud` and `vp_kid == vp.holder` | `VcError::ChallengeMismatch` / `InvalidSignature` |
| Key Chaining | `did_key_to_ed25519_pk(batch_vc.issuer) == del_vc.credential_subject.delegate_pk` & matching `cert_id`/`delegate_id` | `VcError::BrokenKeyChain` |
| Transparency Evidence Binding | Valid RFC 9942 receipts ($2k > n + f$, fresh) AND decoded `TrustLogEvent` fields match `credentialSubject` bit-for-bit | `VcError::TrustLogReceipt` / `InvalidEvidence` |
| Revocation Enforcement | `del_vc.revocation_epoch >= min_revocation_epoch` AND no verified `Revoke` in `RevocationView` targets `delegate_id`, `cert_id` (`<= ev.epoch`), or `batch_id` | `VcError::Revoked` |
| Inner Merkle & Auth | `inner.batch_id == batch_vc.batch_id`, `verify_core_merkle_strict` succeeds against `batch_vc.merkle_root`, embedded `a_sig`/`b_sig` verify | `VcError::InvalidInnerProof` |
| Single-Spend Settlement | `registry.commit(eta, tx_digest, batch_id)` succeeds | `VcError::Registry(DoubleSpendConflict)` |

### D. Cross-Runtime Implementation Mapping

| Runtime | Symbols | File |
|---|---|---|
| **Rust (DID)** | `ed25519_pk_to_did_key`, `did_key_to_ed25519_pk` | [`rust/vc-envelope/src/did.rs`](../../rust/vc-envelope/src/did.rs) |
| **Rust (Models)** | `DelegationVcPayload`, `BatchManifestVcPayload`, `AuthorizationVpPayload`, `TransparencyLogEvidence`, `CoreSpendProof`, `InnerTornNoteProof`, `VerifiedPresentationSummary`, `verify_core_merkle_strict` | [`rust/vc-envelope/src/models.rs`](../../rust/vc-envelope/src/models.rs) |
| **Rust (Pipeline)** | `issue_delegation_vc`, `issue_batch_manifest_vc`, `issue_authorization_vp`, `RevocationView`, `verify_and_spend_vp` | [`rust/vc-envelope/src/cose_vcdm.rs`](../../rust/vc-envelope/src/cose_vcdm.rs) |

### E. Operational Contract

- **Inputs:** Tagged `AuthorizationVp` bytes, expected `(nonce, aud)`, pinned `trusted_root_pk`, `trusted_log_pk`, `trusted_log_origin`, `WitnessPolicy`, `RevocationView`, mutable `NullifierRegistry`, and `now_ms`.
- **Fail-Closed Guarantee:** Steps 1–6 execute completely *before* Step 7 touches `NullifierRegistry`. Any challenge mismatch, broken key chain, tampered evidence, revoked delegation/batch, or invalid Merkle path leaves `registry.commit_count(eta) == 0`.

### F. Composability & Interface Boundary

Top-level settlement entrypoint tying together Tier 0–2 verifiable logs (Chapters 8–10), Track 1 note commitments (Chapters 1–2, 4–5), and deterministic sharded single-spend consensus (Chapter 11).

---

## Master Cross-Reference Matrix

Maps every formalized Lean theorem, [`vectors/v1_golden.json`](../../vectors/v1_golden.json) field, and automated test across all runtimes.

| Ch. | Component | Lean 4 Theorem(s) | Golden Vector Field (`vectors/v1_golden.json`) | Automated Test Case(s) |
|---|---|---|---|---|
| 1 | `encodeTuple` | `natToBE4_injective`, `encodePart_prefix_injective`, `encodeTuple_injective`, `rawConcat_not_injective` | `core.notes[*].leafHex`, `core.txDigestHex`, `walletV1.boundAuthorizationDigestHex` | Node: `leaf and txDigest use injective length-prefixed encoding and gate legacy raw concat` ([`node/index.test.js`](../../implementations/node/index.test.js)); Java: `lengthPrefixedHashingPreventsBoundaryCollisionsAndGatesLegacy` ([`TornNoteTest.java`](../../implementations/java/src/test/java/io/tornnote/TornNoteTest.java)) |
| 2 | Padded Merkle + `EMPTY_LEAF` | `odd_leaf_duplication_root_collision`, `padded_three_leaves_eq`, `padded_tail_distinct_from_dup`, `perfectTree_verify_sound`, `verifyMerkleStrict_rejects_padding_slot`, `verifyMerkleStrict_rejects_high_bits` | `emptyLeafHex`, `core.noteCount`, `core.expectedDepth`, `core.rootHex`, `core.proofForSelectedIndex`, `zkReference.emptyLeafHex`, `zkReference.rootHex` | Node: `odd-leaf Merkle padding uses domain-separated EMPTY_LEAF and rejects padding slots` ([`node/index.test.js`](../../implementations/node/index.test.js)); ZK Ref: `odd-leaf inventories use EMPTY_LEAF padding and reject out-of-range or depth-mismatched paths` ([`zk/reference.test.js`](../../zk/reference.test.js)); Java: `oddLeafEmptyPaddingAndStrictBounds` ([`TornNoteTest.java`](../../implementations/java/src/test/java/io/tornnote/TornNoteTest.java)) |
| 3 | $\mathbb{F}_{2^8}$ & Bound Shamir | `gfMul_comm`, `gfMul_assoc`, `gfMul_inv_cancel`, `shamir_two_share_reconstruct`, `shamir_single_share_perfect_secrecy`, `shamir_two_of_three_perfect_secrecy`, `admitAll_sound` | *(Standalone SSS/Vault binary payloads)* | Node: `any threshold subset reconstructs the original secret`, `duplicate coordinates and malformed shares are rejected` ([`node/shamir.test.js`](../../implementations/node/shamir.test.js)); `trusted signed shares reconstruct the plaintext`, `public-key substitution is rejected against enrollment refs`, `duplicate presentations do not satisfy a threshold` ([`node/bound-shamir.test.js`](../../implementations/node/bound-shamir.test.js)); `Torn Note vault round-trips with any two of three valid shares` ([`node/identity-vault.test.js`](../../implementations/node/identity-vault.test.js)) |
| 4 | 3-of-3 Custody & Key Homomorphism | `verifyCore_complete`, `strict_subset_insufficiency`, `no_out_of_inventory_fabrication`, `scaffolding_key_homomorphism` | `core.master`, `core.notes[*]`, `core.signatures.{masterHex,aHex,bHex}` | Node: `ed25519 torn note authorize and verify`, `p256 torn note authorize and verify`, `matches cross-language v1_golden.json core and bound vectors` ([`node/index.test.js`](../../implementations/node/index.test.js)); Java: `bothBackends`, `matchesCrossLanguageV1GoldenVector` ([`TornNoteTest.java`](../../implementations/java/src/test/java/io/tornnote/TornNoteTest.java)); `stolenMasterKeyIsEnoughForSingleKeyButNotForThreeFactorModels`, `anyMissingTornNoteFactorCausesRejection`, `tornNoteRejectsAnUnissuedAuthorizationObject` ([`AuthorizationComparisonTest.java`](../../implementations/java/business-identity-wallet/src/test/java/io/tornnote/wallet/AuthorizationComparisonTest.java)); `fabricatedNoteOutsideIssuerInventoryIsRejected` ([`IssuerVerifierSeparationTest.java`](../../implementations/java/business-identity-wallet/src/test/java/io/tornnote/wallet/IssuerVerifierSeparationTest.java)) |
| 5 | Canonical Tx & Domain Sep | `exact_action_binding_legacy`, `legacy_and_bound_domain_separated`, `v1_prevents_note_splicing` | `core.transactionUtf8`, `walletV1.{transactionCanonicalHex, transactionDigestHex, idempotencyKey, noteAuthorizationCanonicalHex, noteAuthorizationDigestHex, boundAuthorizationDigestHex, boundSignatures}` | Java: `payloadInsertionOrderDoesNotChangeCanonicalDigest`, `idempotencyKeyIsTenantScopedAndStableForTransactionRetries`, `matchesCrossLanguageV1GoldenVectorWalletEnvelope` ([`TransactionBindingV1Test.java`](../../implementations/java/business-identity-wallet/src/test/java/io/tornnote/wallet/TransactionBindingV1Test.java)); `compiledLibraryBindsAuthorizationToExactTransaction` ([`BusinessIdentityWalletTest.java`](../../implementations/java/business-identity-wallet/src/test/java/io/tornnote/wallet/BusinessIdentityWalletTest.java)); ZK Ref: `canonical transaction encoding ignores object insertion order recursively` ([`zk/reference.test.js`](../../zk/reference.test.js)) |
| 6 | Circom ZK & Poseidon | `boolean_constraint_iff`, `selector_sound`, `selector_malleable_without_boolean_constraint`, `nullifier_independent_of_transaction`, `same_note_distinct_tx_same_nullifier`, `nullifier_uniquely_binds_note_secrets`, `no_scalar_alias_below_suborder`, `circom_rejects_zero_scalar` | `zkReference.{batchIdUtf8, notes, rootHex, proofForSelectedIndex, message, nullifierHex, txDigestHex}` | Circom ([`zk/circuit/test.mjs`](../../zk/circuit/test.mjs)): 256 positive witnesses + 16 attacks (`path-bit=2`, `scalar-alias`, `zero-scalar-x/zA/zB`, `wrong-batch-id`, etc.) + 10,000 differential vectors; ZK Ref ([`zk/reference.test.js`](../../zk/reference.test.js)): `changing batchId changes both nullifier and transactionDigest`, `matches cross-language v1_golden.json zkReference vector` |
| 7 | Verifier Spend Store | `init_invariant`, `step_preserves_invariant`, `reachable_store_invariant`, `terminal_state_immutable` | *(Runtime stateful boundary)* | Java: `onlyOneConcurrentVerifierCallCanConsumeTheSameNote` ([`IssuerVerifierSeparationTest.java`](../../implementations/java/business-identity-wallet/src/test/java/io/tornnote/wallet/IssuerVerifierSeparationTest.java)); `replayIsRejectedWhenConventionalBaselineAlsoUsesOneTimeState` ([`AuthorizationComparisonTest.java`](../../implementations/java/business-identity-wallet/src/test/java/io/tornnote/wallet/AuthorizationComparisonTest.java)); ZK Ref: `nullifier registry rejects replay`, `nullifier registry rolls back on failed settlement` ([`zk/reference.test.js`](../../zk/reference.test.js)) |
| 8 | TrustLog Merkle & Tiles | `largestPow2Lt_bounds`, `largestPow2Lt_between`, `tlogRoot_injective_same_len`, `consistency_proof_sound` | *(LogCRHF CBOR statements)* | Rust ([`trust_log_tests.rs`](../../rust/trust-log/tests/trust_log_tests.rs)): `log_crhf_disjoint_and_consistency_sound_for_all_sizes`, `c2sp_tile_paths_and_partial_and_full_tiles` |
| 9 | Byzantine Witness Quorum | `quorum_honest_intersection`, `witness_quorum_anti_equivocation`, `two_k_gt_n_insufficient_with_one_byzantine` | *(Witness checkpoints)* | Rust ([`trust_log_tests.rs`](../../rust/trust-log/tests/trust_log_tests.rs)): `byzantine_quorum_rejects_two_k_gt_n_when_f_is_one`, `witness_returns_409_conflict_on_equivocation_or_rollback_and_rejects_stale_checkpoints`, `http_server_exposes_entries_receipts_tiles_and_witness_409_conflict` |
| 10 | RFC 9943 Policy & RFC 9942 COSE | `delegation_quota_invariant`, `unpoliced_log_allows_over_issuance` | `zkReference.{batchIdUtf8, noteCount, rootHex}` (tested in anchored batch) | Rust ([`trust_log_tests.rs`](../../rust/trust-log/tests/trust_log_tests.rs)): `trust_log_enforces_rfc9943_quota_revocation_and_emits_verifiable_rfc9942_cose_receipts` |
| 11 | Sharded Nullifier Registry | `reachable_store_invariant` (`commitCount <= 1` applied per shard) | `zkReference.{batchIdUtf8, nullifierHex, txDigestHex, rootHex}` | Rust ([`e2e_lifecycle.rs`](../../rust/nullifier-registry/tests/e2e_lifecycle.rs)): `shard_routing_and_spend_state_machine_invariants`, `end_to_end_golden_vector_issuance_spend_conflict_and_trust_log_anchor`, `http_spend_idempotent_409_conflict_and_anchor_endpoint` |
| 12 | W3C VCDM 2.0 & OpenID4VP | Composes Ch. 1, 2, 4, 5, 8, 9, 10, 11 theorems end-to-end | `core.{noteCount, selectedIndex, notes[2], rootHex, proofForSelectedIndex, txDigestHex, signatures}`, `zkReference.{batchIdUtf8, nullifierHex}` | Rust ([`vc_vp_tests.rs`](../../rust/vc-envelope/tests/vc_vp_tests.rs)): `did_key_round_trips_ed25519`, `valid_openid4vp_presentation_verifies_and_spends_nullifier`, `wrong_nonce_or_aud_replay_is_rejected`, `broken_issuer_to_delegate_key_chain_is_rejected`, `tampered_evidence_receipt_is_rejected`, `double_spend_through_vp_returns_double_spend_conflict`, `revoked_delegate_or_batch_is_rejected` |
| 13 (`v0.2`) | Curve-Free Goldilocks STARK & `HybridPq` | `same_note_distinct_tx_same_nullifier_pq`, `nullifier_binds_secrets_pq`, `curve_free_relation_rejects_tripwire` | *(Curve-free `proofs/stark_proof.json`)* | [`stark_tests.rs`](../../rust/zk-stark/tests/stark_tests.rs) (`3` tests) & [`v020_pqc_and_nullification.rs`](../../rust/vc-envelope/tests/v020_pqc_and_nullification.rs) (`hybrid_pq_witnessed_chain_and_curve_free_stark_e2e`) |
| 14 (`v0.2`) | Tripwires, Velocity, `BlindRelay` & `ShardWal` | `tripwire_spend_revokes_batch`, `revoked_batch_blocks_all_future_spends`, `velocity_bound_invariant`, `unbounded_epoch_burst_breaks_velocity` | *(Runtime `v0.2.0` state/WAL artifacts)* | [`relay_tests.rs`](../../rust/oblivious-relay/tests/relay_tests.rs) (`2` tests) & [`v020_pqc_and_nullification.rs`](../../rust/vc-envelope/tests/v020_pqc_and_nullification.rs) (`velocity_circuit_breaker_and_quarantine_block_compromised_delegate_burst`, `crash_safe_shard_wal_survives_restart_and_truncates_partial_tail`, `oblivious_relay_e2e_catches_blind_signing_and_hides_plaintext`) |

---

## `v0.2.0` Core Extensions (Curve-Free PQC & Active Nullification)

The `v0.2.0` release extends Chapters 4, 6, 8, 10, and 11 without breaking core invariants:

```mermaid
flowchart LR
    GQ["Goldilocks p = 2^64 - 2^32 + 1\n+ Poseidon2 8x64"] --> ST["torn-note-zk-stark\nFRI Merkle-IOP (0 Curves)"]
    PQ["SignatureSuite::HybridPq\n(Ed25519 + SLH-DSA-SHA2-FORS)"] --> TL["TrustLog + Receipts"]
    VEL["VelocityPolicyConfig\n(Sliding Window + Quarantine)"] --> TL
    TW["Tripwire Decoys\n(commit -> BATCH_REVOKED)"] --> NR["NullifierRegistry + ShardWal\n(TNWL + CBOR + SHA-256)"]
    RL["BlindRelay\n(MAC Stream + CanonicalTxPreview)"] --> ST
```

1. **Curve-Free Spend Relation ([`CurveFreeZKRelation.lean`](../../lean/TornNoteFormal/CurveFreeZKRelation.lean), [`rust/zk-stark/`](../../rust/zk-stark/)):** Replaces BabyJubjub scalar multiplication with 4-limb Goldilocks ($p = 2^{64} - 2^{32} + 1$) Poseidon2 key derivation `derive_note_key` and nullifier derivation `derive_nullifier_pq`, enforced via a 16-query SHA-256 Merkle-IOP FRI-STARK (`prove_spend` / `verify_spend`) and wired into `SpendProofV2::CurveFreeStark` ([`cose_vcdm.rs`](../../rust/vc-envelope/src/cose_vcdm.rs)).
2. **Hybrid PQ Signatures ([`rust/trust-log/src/pqc.rs`](../../rust/trust-log/src/pqc.rs)):** `HybridKeypair` pairs Ed25519 with stateless hash-based SLH-DSA-SHA2-FORS ($k=32$, height $a=4$). Both verification gates must pass whenever `SignatureSuite::HybridPq` is configured.
3. **Cryptographic Tripwires ([`TripwireRevocation.lean`](../../lean/TornNoteFormal/TripwireRevocation.lean), [`rust/nullifier-registry/src/registry.rs`](../../rust/nullifier-registry/src/registry.rs)):** Indistinguishable `tripwire_commitments` trigger `RegistryError::TripwireTriggeredBatchRevoked` and `TrustLogEvent::Revoke`, invalidating all future spends in the parent batch (`revoked_batch_blocks_all_future_spends`).
4. **Velocity Breakers ([`VelocityPolicy.lean`](../../lean/TornNoteFormal/VelocityPolicy.lean), [`rust/trust-log/src/policy.rs`](../../rust/trust-log/src/policy.rs)):** `VelocityPolicyConfig` bounds admitted notes inside sliding windows of length `window_epochs` (`velocity_bound_invariant`) and enforces quarantine cooldowns (`QuarantineCooldownActive`).
5. **Oblivious Relay & Persistent Shard WAL ([`rust/oblivious-relay/`](../../rust/oblivious-relay/), [`rust/nullifier-registry/src/wal.rs`](../../rust/nullifier-registry/src/wal.rs)):** `BlindRelay` routes stream-encrypted MAC envelopes (`seal_challenge_envelope`) while `FactorDevice::review_and_sign` checks `CanonicalTxPreview` ("no blind signing"); `ShardWal` persists commits, tripwire bans, and epoch anchors using `TNWL`-framed, `SHA-256`-checksummed CBOR entries with `sync_data()` and crash-tail truncation.

For full `v0.2.0` migration details and attack walkthroughs, see [`docs/releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md`](../releases/v0.2.0/RELEASE_SPEC_AND_MIGRATION.md) and [`docs/releases/v0.2.0/ATTACK_NULLIFICATION_PLAYBOOK.md`](../releases/v0.2.0/ATTACK_NULLIFICATION_PLAYBOOK.md).
