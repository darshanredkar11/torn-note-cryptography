# Split notes: nullifying a stolen device by destroying the other halves

**Status:** draft section for review by Darshan Redkar. Implemented in `pillars/01-core/src/split-note`. Not independently reviewed.

## 1. Idea

A note is torn. The device keeps Half A and the server keeps Half B ("Server Share" in `ARCHITECTURE_AND_PHILOSOPHY.md`). On a theft report the server destroys its halves, so the stolen ones have nothing to be joined to.

This differs from revocation. A revoked credential is still valid, and a list says to ignore it: lose or edit the list, and it works again. Here the capability no longer exists anywhere, and the server itself could not honour the note.

## 2. Construction

A book has `T` epochs of `K` notes. Position `i = (t-1)K + (j-1)` identifies note `j` of epoch `t`. `Tag(...)` is SHA-256 over a domain tag and `encodeTuple(...)`.

**Secrets.** Device and server draw `S^A_1` and `S^B_1` independently, and each ratchets its own:

    S^X_{t+1} = Ratchet(S^X_t)          x^X_i = HalfSeed(S^X_t, X, i)

**Halves.** `x^X_i` seeds one FORS instance (`k = 32`, `a = 4`), the single-use leaf of `XMSS-MT-SHA2-FORS-H16`, at an address no witness key can use. Its public key is `P^X_i`.

**Book.** Leaves are the core leaves of chapter 2 with `id_i = pk_seed || BE32(i)`:

    L_i = SHA-256(0x00 || encodeTuple("TORN-NOTE/leaf/v1", id_i, P^A_i, P^B_i))

The padded root `C_0` is computed by both sides, and the device aborts if they differ.

**Spend.** For the four anchors:

    D = Tx(C_0, t, j, aud, nonce, cb, action)

The device sends `(t, j, sigma_A, path)`. The server recovers `P^A_i` from `sigma_A`, derives `P^B_i` from the half it holds, checks the path to `C_0`, signs `D` with `x^B_i`, and erases `x^B_i`. In an approval `cb` is the digest of the passkey assertion, which makes the passkey the `Master` factor.

**Window.** On entering epoch `t` the server expands the `K` halves of `t`, ratchets, and erases `S^B_t`. It keeps epochs `t-1` and `t`. The papers use `[t-D, t+D]`; the upper side is empty here because the server announces the epoch.

**Report.** Erase all expanded halves and `S^B`.

## 3. Properties

| Property | Why | Checked by |
|---|---|---|
| Single use | Half B signs once and is erased | `spent_at_most_once`; 16-way races |
| No list of used notes | A note is live iff its Half B exists | `storage_does_not_grow` |
| Nullified on report | Nothing remains to sign with, now or later | `reported_device_never_spends_again`; browser tests |
| Other devices unaffected | Books are independent | `report_leaves_other_devices_alone` |
| Strict subset insufficiency | Each factor signs `D` | `strict_subset_insufficiency` (existing) |
| Past epochs closed on both sides | One-way ratchets | `forgotten_epoch_stays_forgotten` |
| No curves in the note | FORS and SHA-256 only | By construction |

The Lean theorems are in `lean/TornNoteFormal/SplitNote.lean`. They model the server's bookkeeping. Signature unforgeability is assumed, as in `Authorization.lean`.

## 4. Measurements

`split_note_bench`, two shared cores, `T = 30`, `K = 32`:

| | Split note | STARK note through `torn-note-server` |
|---|---|---|
| Sent per spend | 5,484 B | about 630 KB |
| Server time per spend | 0.41 ms | about 34 ms, measured before the proof was blinded |
| Stored per spend | 0 B | about 45 KB |
| Stored per device | At most about 5 KB, whatever is spent | Grows with every spend |

The two do different jobs. The STARK lets a device prove a note while keeping its secrets, with no half on the server. Neither hides which note was spent: the STARK's public statement holds `C_0`, `epoch_t` and `note_j`, and a split note's server holds the other half. See [`STARK_PRIVACY.md`](STARK_PRIVACY.md).

## 5. Open questions

1. **Several servers.** Entangled Mesh agrees on what has been *spent*. Split notes need agreement on what has been *destroyed*. Options are one owner per book, or a threshold of servers sharing Half B through the bound Shamir scheme of chapter 3.
2. **Backups** can hold destroyed halves. Wrapping `S^B` under a key in hardware, and erasing that key on report, would close this.
3. **One-time use of Half A** depends on the device saving its counter first. A device restored from a backup could sign twice with one half. The server's half would already be gone, so the note is still single-use, but the scheme's assumption is broken for that key.
4. **A proof of security** for the combined construction, reducing to FORS unforgeability and SHA-256 collision resistance.
