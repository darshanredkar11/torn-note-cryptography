# Torn Note Core: Bounded-Window, Single-Use, Four-Anchor Post-Quantum Action Capabilities with Hash-Native and Zero-Knowledge Profiles

**Abstract—** Modern enterprise and delegated authentication predominantly deploys multi-use bearer tokens backed by global certificate revocation lists (CRLs) or unbounded server session stores whose state grows linearly with credential lifetime and revocation history. Even short-lived OAuth 2.0 tokens and proposed IETF Transaction Tokens (`draft-ietf-oauth-transaction-tokens`) remain replayable within their validity window if captured at an endpoint, over a compromised reverse proxy, or inside an automated execution loop. We present *Torn Note Core*, a single-use capability architecture that couples each invocation atomically to four independent cryptographic anchors—target audience (`aud`), fresh per-invocation challenge (`nonce`), workload or FIDO2 channel binding (`cb`), and canonical transaction payload (`tx_digest`)—and enforces consumption over a bounded self-evicting sliding-window state `[t - Δ, t + Δ]`. We instantiate two interoperable capability profiles sharing one delegation root and transparency log (`XMSS-MT-SHA2-FORS-H16` under `2k > n + f` witness quorums): (1) a lightweight **Hash-Native Default Profile** (`535–727 B` COSE capability wire size; `35.25–54.61 µs` prove+issue and `105.54–165.84 µs` verify+spend in `--release`), and (2) an optional curve-free **`Plonky3` KoalaBear `Poseidon2` FRI-STARK Profile** achieving `130`-bit conjectured FRI security (`log_blowup = 3`, `42` queries, `4` PoW bits) with `O(1)` hardware-gated epoch folding (`0.850 ms` epoch fold, `0.906 ms` spend prove, `2.276 ms` verify, `124 KB` peak RAM, `218,646 B` COSE spend envelope). Fine-grained revocation is achieved via server-derived `LeafAddress` surgical decoys requiring zero client hints and retaining bounded `O(window)` memory (`64,128 B` estimated heap across `1,000,000` decoys over `1,000` epoch rotations) while leaving `9/9` healthy sibling notes under the same root commitment `C_0` operational. Core invariants are verified across `31` Rust crate tests (`torn-note-vc-envelope`), `7` STARK tests, `6` nullifier-registry tests, `8` trust-log tests, `3` oblivious-relay tests, and zero-`sorry` Lean 4 formal protocol models.

**Index Terms—** Single-use capabilities, nullifier registries, bounded sliding-window state, post-quantum cryptography, FRI-STARK, transparency logs, IETF Transaction Tokens.

---

## I. Introduction and Positioning Against Transaction Tokens

Bearer authentication separates authentication proof from authorization consumption: once an access token or JWT is minted for a subject and audience, any party holding that string inside its validity interval can replay it across identical—or, if weakly scoped, modified—downstream requests. Recent standardization around OAuth 2.0 Token Exchange (RFC 8693) and IETF Transaction Tokens (`draft-ietf-oauth-transaction-tokens`) improves auditability by binding downstream hops to a signed transaction context, yet a Transaction Token remains a **reusable** JWT over its TTL window and continues to rely on global issuer key rotation or external revocation lists for mid-flight termination.

*Torn Note Core* fills the single-use cryptographic gap beneath such transaction workflows without eliminating explicit state or falling back to linear-growth CRLs:
1. **Bounded Self-Evicting Sliding-Window State `[t - Δ, t + Δ]`:** Rather than keeping historical revocation sets forever ("Zero-CRL" marketing overstates statelessness), verifiers maintain per-epoch consumed nullifier and decoy buckets strictly for the active window `[t - Δ, t + Δ]`. Expired epoch buckets (`< t - Δ`) are evicted deterministically in memory and WAL rotation, ensuring bounded `O(window)` heap residency regardless of long-horizon issuance volume.
2. **Dual Proof Profiles Behind One Root Commitment:** Deployments choose per-workload between the **Hash-Native Default Profile** (`535 B` for `max_k = 16`, `727 B` for `max_k = 1,024`, microsecond latency) for high-frequency microservice/agent loops, or the **Plonky3 KoalaBear STARK ZK Profile** (`130`-bit conjectured FRI security, `218,646 B` COSE) when unlinkability across note indices within a batch is required.
3. **Zero Elliptic Curves in Core Accountability:** Witnessed append-only transparency logging uses `XMSS-MT-SHA2-FORS-H16` hash-based signatures (`65,536` single-use leaf keys per tree) under Byzantine witness quorums (`2k > n + f`), paired with BLAKE3 / KoalaBear Poseidon2 hashing.

---

## II. Four-Anchor System and Threat Model

We assume three concurrent threat classes:
- **Memory & Credential Exfiltration:** An endpoint or sidecar leaks active secret state (`leaf_secret` or current-epoch secret `S_t`); the root seed `S_0` is permanently erased after enrollment (`enroll_device` / `enroll_device_with_hw_gate` zeroization).
- **Adversary-in-the-Middle (AiTM) Relay & Intent Mutation:** An attacker intercepts an authorization presentation (`AuthorizationVp` or `HashNativeCapabilityToken`) and replays it toward another audience `aud'`, under another challenge `nonce'`, on another TLS/FIDO2 channel `cb'`, or with modified canonical parameters `tx'`.
- **Equivocating Intermediate Issuers & Sub-Task Compromise:** A delegated batch issuer attempts split-view certificate issuance bypassing `max_note_count` or `max_batches`, or a single delegated worker (`note_j`) is compromised mid-batch requiring immediate revocation without disrupting honest siblings sharing `C_0`.

To defeat all three simultaneously, every accepted spend must bind four cryptographic anchors:

$$\eta = H_{\eta}\!\left(n_{t,j},\ \mathsf{aud\_digest}(\mathsf{aud}),\ \mathsf{nonce\_digest}(\mathsf{nonce}),\ \mathsf{cb}\right), \qquad \mathsf{tx} = H_{\mathsf{tx}}(\mathsf{aud}, \mathsf{nonce}, \mathsf{cb}, \mathsf{action})$$

Mutating any single bit of `aud`, `nonce`, `cb`, or `action` triggers complete avalanche in `tx_digest` and `eta`, invalidating holder proof-of-possession signatures, STARK/Hash-Native verification, and nullifier uniqueness simultaneously.

---

## III. Cryptographic Constructions

### A. Hash-Native Default Profile (`pillars/01-core/src/vc-envelope/src/hash_native.rs`)
During enrollment (`enroll_hash_native_batch`), a device commits `max_k <= 4,096` leaf secrets derived via domain-separated BLAKE3 (`TORN-HN/secret/v1`, keyed by `root_seed`, 16-byte `salt`, and 1-based `note_j`) into a padded binary Merkle tree (`TORN-HN/leaf/v1`, `TORN-HN/pair/v1`, `TORN-HN/empty-leaf/v1`) yielding `C_0`. For long-lived sessions, the heavy W3C VCDM 2.0 `DelegationVc` + `BatchManifestVc` chain and its PQ `TrustLog` receipts are verified once via `verify_vc_chain_anchor` into a `VerifiedVcAnchor`.

Per invocation, the prover supplies a binary-framed `COSE_Sign1` capability token (`application/torn-hn+cose`, magic `TNHN1\0`) carrying `(epoch_t, note_j, t_max, max_k, salt, leaf_secret, c0, cb, tx_digest, nullifier, merkle_path, batch_id, aud, nonce)` plus the holder's Ed25519 signature. Avoiding Serde CBOR integer-array byte inflation keeps full signed capabilities strictly under `1 KB` (`535 B` at `max_k = 16`, `727 B` at `max_k = 1,024`).

### B. Curve-Free Plonky3 KoalaBear STARK Profile (`pillars/01-core/src/zk-stark/`)
When privacy against linking `note_j` across requests is required, `zk-stark` replaces explicit Merkle siblings with `Plonky3 0.8.0` univariate AIR proofs over the 31-bit KoalaBear field ($p = 2^{31} - 2^{24} + 1$) using Poseidon2 permutations and `130`-bit conjectured FRI soundness (`log_blowup = 3`, `num_queries = 42`, `query_proof_of_work_bits = 4`):
- **`TornNoteRatchetAir` / `SpendStepAir`:** Constrains `note_j`, `epoch_t`, `t_max`, `max_k`, and `(aud_digest, nonce_digest, channel_binding)` directly inside trace columns and public inputs, preventing witness omission or unconstrained zero-trace forgery.
- **$O(1)$ Hardware-Gated Epoch Folding:** Rather than re-proving linear epoch ratchets `1..t` on every request, `advance_epoch_checkpoint` folds step $S_t \to S_{t+1}$ (`zeroize_secret_state` scrubbing prior $S_t$ in place) paired with a `C_0`-bound `HardwareCounterEpochGate` Ed25519 signature (`104 B` hardware epoch token), keeping per-spend AIR proving constant in `t`.
- **Hardened CBOR Decoding:** Both `verify_ratchet_spend` and `verify_spend_step` enforce `MAX_STARK_PROOF_CBOR_BYTES` and execute `ciborium` + `p3_uni_stark::verify` inside `std::panic::catch_unwind` so malformed proofs return structured errors with zero verifier panics.

### C. Witnessed Transparency Log & Oblivious Relay (`trust-log`, `oblivious-relay`)
Issuance events (`Delegate`, `Batch`, `Revoke`) enter an append-only SHA-256 Merkle log cosigned by a quorum $2k > n + f$ of independent witnesses enforcing `MAX_FUTURE_SKEW_MS = 60_000` and unique witness public keys (blocking Sybil double-counting under `quorum_k`). Hybrid witness signatures deploy `XMSS-MT-SHA2-FORS-H16` (`65,536` single-use leaf keys per multi-tree instance). For high-assurance split-custody approvals, `FactorDevice::review_and_sign` validates encrypted envelopes via constant-time MAC equality (`ct_eq`) and strict TTL expiry (`now_ms <= expires_at_ms`), preventing blind coordinator transaction substitution.

### D. Bounded Sliding-Window State & Server-Derived Surgical Decoys (`nullifier-registry`)
Accepted spends commit atomically into sharded `NullifierShard`s (`Sha256`-checksummed `ShardWal` recording `(note_epoch, SpendReceipt)` for crash recovery). Duplicate `(eta, tx_digest, batch_id)` retries are idempotent, whereas differing `tx_digest` triggers HTTP `409 DoubleSpendConflict`. For targeted revocation inside `[t - Δ, t + Δ]`, verifiers never rely on client-supplied leaf headers; instead `AuthoritativeDecoyPolicy` derives `LeafAddress::derive(aud, expected_route_scope, auth_epoch, auth_note_idx)` from the STARK/Hash-Native-proven `(epoch_t, note_j)` and queries `SurgicalDecoyTable` prior to mutating `NullifierRegistry`.

---

## IV. Experimental Evaluation (`--release`, Rust 1.x Offline Workspace)

All measurements below were collected from `--release` binaries built from the hardened `v1.0.0` workspace (`--offline --locked`):

| Profile / Metric | Configuration / Workload | Measured Result |
|---|---|---|
| **Hash-Native (`max_k = 16`)** | `hash_native_bench` | `535 B` COSE token (`424 B` CBOR), `91.6 µs` enroll, **`54.61 µs` prove+issue**, **`165.84 µs` verify+spend** |
| **Hash-Native (`max_k = 1,024`)** | `hash_native_bench` | `727 B` COSE token (`795 B` CBOR), `1,354.9 µs` enroll, **`35.25 µs` prove+issue**, **`105.54 µs` verify+spend** |
| **`Plonky3` Ratchet `t = 1` (`BLAKE3`)** | `audit_bench` (`130`-bit FRI) | `0.907 ms` prove, `1.195 ms` verify, `125 KB` RAM, `112,227 B` COSE |
| **`Plonky3` Ratchet `t = 365` (`BLAKE3`)** | `audit_bench` (`130`-bit FRI) | `7.450 ms` prove, `1.920 ms` verify, `4,000 KB` RAM, `184,713 B` COSE |
| **`Plonky3` $O(1)$ Folded (`BLAKE3`)** | `audit_bench` (`130`-bit FRI) | `0.850 ms` fold, **`0.906 ms` spend prove**, **`2.276 ms` verify**, `124 KB` RAM, `218,646 B` COSE |
| **`Plonky3` $O(1)$ Folded (`SHAKE256`)** | `audit_bench` (`130`-bit FRI) | `1.339 ms` fold, `1.346 ms` spend prove, `2.633 ms` verify, `124 KB` RAM, `218,565 B` COSE |
| **Sliding-Window Rollover (`Gate 2`)** | `10,000` devices, `1,000` rotations | **`156,614.618 ops/s`**, `0` boundary replays, `64/96` peak buckets |
| **Surgical Decoy Sibling Isolation (`Gate R3`)** | `10` siblings under one `C_0`, `L_3` decoyed | `L_3` rejected (`0` registry writes); **`9/9` siblings** accepted on `+1` |
| **Surgical Decoy Eviction (`Gate R4`)** | `1,000` epochs × `1,000` decoys (`1M` ops) | `2` retained epoch buckets, `2,000` leaves, **`64,128 B` est. heap** |

Formal protocol models across `13` Lean 4 modules (`107` public theorems, `0` `sorry`, `0` custom axioms) establish Merkle soundness, quota bounds, single-spend conservation, Shamir threshold secrecy, `2k > n + f` quorum uniqueness, and unforgeability of `SurgicalRevocation.lean` `LeafAddress` derivation.
