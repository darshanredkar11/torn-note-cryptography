# `v0.5.0` — Bounded-Window Surgical Leaf Decoys & Pre-Expired Single-Pass Revocation

**Release Focus:** Classical global CRLs and nuclear root blacklists (`C_0` or `batch_id`) punish healthy sessions whenever a single device token leaks, and still require linear state growth across every edge node. `v0.5.0`+ replaces global revocation with **bounded self-evicting sliding-window state (`[t - Δ, t + Δ]`)** and **Surgical Leaf Decoys** ([`rust/nullifier-registry/src/surgical_decoy.rs`](../rust/nullifier-registry/src/surgical_decoy.rs)) wired directly into `KleinBottleStateMachine::transition` and `torn-note-adapter`.

> **`v1.0.0` Security Hardening (`GAP-002`):** In the adapter/server path, `LeafAddress` is derived server-side from STARK-proven `(aud, route_scope, epoch_t, note_j)` rather than trusting unauthenticated client headers (`client_header_spoof_or_omission_cannot_bypass_decoy` in `SurgicalRevocation.lean`).

---

## 1. Address-Blind Leaf Scopes & Single-Pass Expiry

```mermaid
flowchart TB
    Tree["Enrolled Device Tree (Root C_0)"] --> L1["Leaf L_1 (aud, /route, epoch) - Healthy -> Real (+1)"]
    Tree --> L3["Leaf L_3 (Compromised) -> decoy_leaf(L_3, epoch_t)"]
    Tree --> L10["Leaf L_10 (Sibling under C_0) -> Healthy -> Real (+1)"]
    L3 -->|"Checked BEFORE NullifierRegistry write"| Trap["Klein Bottle Twist -> Shadow (-1), 0 DB writes"]
    L1 -->|"Untouched"| Real["200 OK · 271 B Token"]
    L10 -->|"Untouched"| Real
```

1. **Server-Derived Address-Blind Leaf Address (`LeafAddress`):**
   $$\text{LeafAddress} = \text{BLAKE3}(\text{"TORN-LEAF-ADDR/v5\0"} \parallel \text{BE32}(|\text{aud}|) \parallel \text{aud} \parallel \text{BE32}(|\text{scope}|) \parallel \text{scope} \parallel \text{BE64}(t) \parallel \text{BE64}(\text{idx}))$$
   The presented note index (`note_j`) is constrained inside the `Plonky3` STARK AIR (`GAP-001`), and the verifier derives `LeafAddress` server-side so omitting or spoofing client hint headers never bypasses a surgical decoy.
2. **Pre-Expired Single-Pass TTL (`single_pass_ttl = 1`):**
   Every leaf expires upon first observation (`registry.is_nullifier_spent(&best_eta)` flips replay pass #2 directly onto $\sigma = -1$ without mutating `NullifierRegistry`). Out-of-window leaves outside $[t_{\text{now}} - \Delta, t_{\text{now}} + \Delta]$ fail closed once the bounded window rolls over.
3. **Epoch-Bounded `SurgicalDecoyTable`:**
   - Calling `decoy_leaf(leaf_addr, epoch_t)` flips ONLY that single `LeafAddress` into $\sigma = -1$ **before** any `NullifierRegistry` write occurs.
   - `C_0` and all healthy sibling leaves (`L_1..L_10 \setminus \{L_3\}`) continue authenticating cleanly on $\sigma = +1$.
   - Calling `advance_epoch(t)` evicts expired buckets `< t - delta` automatically, keeping decoy memory bounded to $O(\text{active window})$.

---

## 2. Adversarial Gates (`R1–R4`, `SEED=0x544F524E_00000005`)

Executed after final edit (`52/52` Rust workspace tests passing, `0` warnings):

```sh
cd rust && SEED=0x544F524E_00000005 CARGO_INCREMENTAL=0 RUSTFLAGS="-C debuginfo=0" cargo test --offline --workspace --all-targets
cd rust && SEED=0x544F524E_00000005 CARGO_INCREMENTAL=0 cargo run --offline --release --example surgical_revocation_bench
```

| Gate | Invariant Verified | Status | Observed Evidence |
|---|---|---|---|
| **Gate R1** | Pre-expired single-pass + out-of-window zero CRL | **PASS** | `gate_r1_pre_expired_single_pass_and_out_of_window_zero_crl`: pass #1 $\to \sigma = +1$ (`1` write); pass #2 $\to \sigma = -1$ (`0` new writes); epochs `8` & `12` fail silently (`0` CRL entries) |
| **Gate R2** | Address-blind lateral isolation (`Service A` vs `Service B`) | **PASS** | `gate_r2_address_blind_lateral_isolation`: `/route-a` leaf on `Service B /route-b` flips to $\sigma = -1$ with `0` registry writes |
| **Gate R3** | Surgical sibling isolation (`10` siblings under one `C_0`) | **PASS** | `gate_r3_surgical_sibling_isolation` & `gate_r3_adapter_http_post_surgical_leaf_decoy_isolation`: `L_3` flips to $\sigma = -1$ (`reg_delta = 0`, RP `active = false`); all `9/9` healthy siblings pass on $\sigma = +1$ |
| **Gate R4** | Bounded `1,000`-epoch eviction & `--release` timing parity | **PASS** | `1,000,000` decoys processed (`1,000` epochs $\times$ `1,000` leaves): retained `2` buckets (`2,000` leaves, `64,128 B`); `200` vs `200` timing: healthy `+1` `p50=5.760 ms` (`p95=5.938 ms`) vs decoyed `-1` `p50=5.690 ms` (`p95=5.909 ms`) |
| **Gate R5** | Lean 4 Formal Proof Gate (`SurgicalRevocation.lean`) | **PASS** | `cd lean && lake clean && lake build` (`28` jobs, `0` warnings, `0` `sorry`, `0` custom axioms) |

---

## 3. Lean 4 Gate R5 (`lean/TornNoteFormal/SurgicalRevocation.lean`)

Exact `#print axioms` verification output (`NO_SORRY_OR_AXIOM`):
- `TornNoteFormal.SurgicalRevocation.surgical_decoy_preserves_siblings` $\to$ **does not depend on any axioms** (pure constructive proof)
- `TornNoteFormal.SurgicalRevocation.decoyed_leaf_flips_to_shadow_without_registry_write` $\to$ `[propext]`
- `TornNoteFormal.SurgicalRevocation.single_pass_leaf_pre_expired_after_spend` $\to$ `[propext, Classical.choice, Quot.sound]`
- `TornNoteFormal.SurgicalRevocation.address_blind_scope_isolation` $\to$ `[propext, Classical.choice, Quot.sound]`
