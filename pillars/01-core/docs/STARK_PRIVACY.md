# What the STARK hides, and the wording to correct

**Status:** for review by Darshan Redkar. The code is fixed. The papers are his, so the sentences below are listed and not edited.

## 1. What was wrong

1. **No blinding.** `zk-stark` used `TwoAdicFriPcs`, for which Plonky3 sets `ZK = false`. Trace columns were opened without masks, so opened values were direct functions of the secret trace. The test `openings_no_longer_show_the_trace` shows columns that are zero in every row being opened as zero.
2. **Soundness was overstated.** `3 * 42 + 4 = 130` counts FRI queries only, by the older estimate. The challenge field was degree 4, about 124 bits, which is a ceiling by itself. Plonky3's calculator (`p3-security`) gives 107 bits conjectured and 63 proven for the former spend proof.
3. **The note number is public.** `C_0`, `epoch_t` and `note_j` are in the public statement of `TornNoteRatchetAir` and `SpendStepAir`.

## 2. What changed

| | Before | Now |
|---|---|---|
| Commitment scheme | `TwoAdicFriPcs` | `HidingFriPcs`, with 5 random codewords |
| Merkle leaves | Unsalted | 5 random elements per row, about 155 bits |
| Randomness | None | New 32-byte seed per proof from the operating system. No randomness, no proof |
| Smallest trace | 16 rows | 128 rows. The library's masking bound is `2 * (queries + 5 * points)`, here 108 |
| Challenge field | Degree 4, about 124 bits | Degree 5, about 155 bits |
| FRI | Blowup 8, 42 queries, 4 grinding bits | Blowup 8, 44 queries, 4 grinding bits |
| Conjectured soundness, all terms | 107 | 128 |
| Proven soundness | 63 | 69 |
| Proof encoding | CBOR | postcard, refusing trailing bytes |

`TornNoteRatchetAir` grows with the epoch. It keeps 128 bits to epoch 4,088 and falls to about 123 at 65,535. The folded proofs have a fixed size.

Measured by `cargo run --release -p torn-note-zk-stark --example stark_bench`, two shared cores, BLAKE3, median of 31:

| | Before | Now |
|---|---|---|
| Spend proof: make | 2.1 ms | 21 ms |
| Spend proof: check | 2.6 ms | 1.8 ms |
| Spend proof: size | 110,698 B | about 122,000 B |
| Epoch fold: make | 2.0 ms | 20 ms |
| Epoch fold: size | 106,941 B | about 119,000 B |
| Whole presentation | 432,441 B | about 470,000 B |

Sizes vary a little from proof to proof, because the masks do.

**The wire format changed.** Old and new proofs refuse each other, so server and clients must be updated together. Nullifiers, commitments, tokens and leaf addresses are the same. Proofs already sent cannot be blinded afterwards, so enroll devices again.

## 3. Why the note number stays public

Hiding mode protects secrets, not public inputs. The verifier uses `note_j` in three protections: the spend key that stops a note being used again under a new challenge, the binding from `GAP-001`, and the `LeafAddress` for surgical decoys from `GAP-002`. Hiding it naively would undo them.

Unlinkable spends need a nullifier that is fixed per note, independent of the challenge and proved in the circuit, so the registry can refuse a second use without learning `note_j`. `C_0` would also have to become a private member of a public set of enrollments. Targeted decoys would then need another handle. That is a design decision, not a fix.

## 4. Sentences to correct

"Unlinkable" is not true of the current code in any of these:

| Where | Says |
|---|---|
| `ieee-paper/IEEE_PAPER.md`, abstract | 130-bit conjectured FRI security, and the timings and sizes of the old proof |
| `ieee-paper/IEEE_PAPER.md`, contribution 2 | STARK profile for "unlinkability across note indices" |
| `ieee-paper/IEEE_PAPER.md`, section B | "When privacy against linking `note_j` across requests is required". The next bullet lists `note_j` among the public inputs |
| `ieee-paper/torn_note_core_ieee.tex`, STARK section and conclusion | The same two claims |
| `whitepaper/WHITEPAPER.md`, profile table | "Unlinkable external user/wallet presentations" |
| `ieee-paper/IEEE_PAPER.md`, section B | "`104 B` hardware epoch token", "`C_0`-bound". It is now 136 B and also signs the checkpoint (section 6) |

A wording that holds: *"The STARK profile proves note validity while hiding the enrollment, epoch and note secrets. It reveals `C_0`, `epoch_t` and `note_j`, so presentations from one enrollment are linkable. Conjectured soundness is 128 bits over all error terms, and 69 bits are proven."*

## 5. Not covered

- No independent review of the constraints, the parameters or this change.
- Plonky3 0.8.0's hiding mode is relied on, not re-proved. Its masking bound comes from [2024/1037](https://eprint.iacr.org/2024/1037), section 4.2.
- Poseidon2 has had much less analysis than SHA-256 or BLAKE3. The note secrets behind a STARK note depend on it. Split notes do not use it.
- Timing of the prover on the device was not examined.

## 6. Folded proofs lean on the gate

`EpochStepAir` shows that `S_{t-1}` leads to `S_t`. `SpendStepAir` shows that a note comes from `S_t`. Neither shows that `S_t` began from the secret inside `C_0`, nor that `t_max` and `max_k` are the enrolled ones. Only `TornNoteRatchetAir` proves that, and it needs `S_0`, which devices erase.

The design gives this job to the epoch gate's signature on the checkpoint. Until this change the gate signed only `C_0`, the epoch and a counter, so a folded login was accepted with an invented secret or a later expiry, by anyone holding the device's signing keys and a gate token. The gate now signs a digest of `state_commit`, `t_max` and `max_k`, and the server compares it. The test is `folded_login_needs_the_enrolled_secret_expiry_and_limit`.

What this leaves: the guarantee is as strong as the gate's key. If the gate's key sits beside the note secret in software, one theft takes both. Proving `C_0` inside the folded proof would need recursion, which Plonky3 0.8.0 does not ship.
