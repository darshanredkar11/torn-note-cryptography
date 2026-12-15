# Bounding Post-Exfiltration Credential Utility via 4-Anchor Single-Pass Capabilities and Sliding-Window State

**Abstract—** Modern enterprise authentication relies predominantly on multi-use tokens paired with global certificate revocation lists (CRLs) or stateful session stores whose memory grows linearly with historical revocations. We present *Torn Note Core*, a credential architecture in which every authentication act consumes an unforgeable single-use capability anchored simultaneously to (i) an append-only Byzantine-witnessed delegation root (`2k > n + f`), (ii) a bounded self-evicting epoch window `[t - Δ, t + Δ]`, (iii) verifier-enforced `(aud, nonce, channel_binding)` digests rejecting Adversary-in-the-Middle relays, and (iv) server-derived `LeafAddress` surgical decoys preventing collateral batch outages. We instantiate both a Hash-Native default profile (`<= 2 KB` COSE VP wire footprint, microsecond prove/verify) and a curve-free `Plonky3` KoalaBear `Poseidon2` FRI-STARK profile achieving `130`-bit conjectured FRI security (`log_blowup = 3`, `42` queries, `4` PoW bits), formalized across zero-`sorry` Lean 4 protocol models.

**Keywords—** Single-use capabilities, nullifier registries, bounded sliding-window state, post-quantum cryptography, FRI-STARK, transparency logs, formal verification.

## I. System & Threat Model
We assume endpoints can suffer memory scraping, delegated intermediate signers can attempt equivocation (`max_byzantine_f`), and attackers actively replay or AiTM-relay captured credentials. Safety goals require that (1) every spent nullifier `eta` maps uniquely to a committed slot in `[1, max_k]`, (2) server state remains bounded to `[t - Δ, t + Δ]` via deterministic `ShardWal` epoch-bucket eviction, and (3) revoking one compromised leaf `L_i` leaves all siblings `L_{j != i}` unaffected.

## II. Cryptographic Constructions
1. *Hash-Native Capability Profile (`pillars/01-core/src/vc-envelope/src/hash_native.rs`):* Uses strict binary BLAKE3 Merkle inclusion (`TORN-HN/leaf/v1`, `TORN-HN/pair/v1`) binding `(salt, t_max, max_k, note_j, leaf_secret)` to `C_0` and channel-bound `eta`.
2. *Curve-Free `Plonky3` STARK Profile (`pillars/01-core/src/zk-stark/`):* Constrains `note_j`, `epoch_t`, `t_max`, `max_k`, and `(aud_digest, nonce_digest, channel_binding)` inside `TornNoteRatchetAir` and $O(1)$ `SpendStepAir` over KoalaBear, reinforced by `C_0`-bound `HardwareCounterEpochGate` Ed25519 attestations.
3. *Witnessed Transparency (`pillars/01-core/src/trust-log/`):* Enforces `2k > n + f` quorum consistency via `XMSS-MT-SHA2-FORS-H16` multi-tree hash-based signatures (`65,536` single-use leaf keys).

## III. Implementation & Empirical Results
All invariants are validated across `rust/Cargo.toml` (`zk-stark`, `vc-envelope`, `nullifier-registry`, `trust-log`, `oblivious-relay`) and Lean 4 formal protocol modules (`lean/TornNoteFormal/`). Verified `proofs/stark_metrics.json` confirms zero elliptic curves and `130`-bit conjectured FRI soundness; Hash-Native tests verify `< 2 KB` full COSE VP framing and sub-millisecond verification.
