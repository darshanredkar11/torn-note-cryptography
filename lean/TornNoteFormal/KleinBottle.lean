/-
  TornNoteFormal.KleinBottle
  Formal Specification of the Non-Orientable Klein Bottle Active Defense State Machine (v1.0.0):

  1. Total transition function (`transition`) over `Orientation` (`Real` / `Shadow`), eliminating
     binary rejection oracles while preserving strict single-spend nullifier conservation.
  2. `shadow_is_absorbing`: No finite sequence of `advance_shadow_session` steps can return
     a `Shadow` token back to `Real`.
  3. `shadow_zero_registry_pollution`: Every rejected / forged / replayed / mutated input
     flips to `Shadow` with zero mutation to `registry`.
  4. `real_single_spend_conservation`: Any `Real` spend burns `eta`; any subsequent `transition`
     with the same `eta` in the active registry deterministically flips to `Shadow`.
  5. `unauthenticated_neck_preserves_revoked_c0s` & `neck_revocation_termination` (`GAP-007`):
     Stepping a `Shadow` session past `D_neck` always appends SIEM telemetry, flags `claimedC0`
     ONLY when cryptographic provenance verified (`provenanceVerified = true`), and leaves
     `revoked_c0s` strictly unmutated on unauthenticated probes (`provenanceVerified = false`).
-/

namespace TornNoteFormal.KleinBottle

inductive Orientation where
  | Real
  | Shadow
  deriving DecidableEq, Repr

structure KleinInput where
  validProof : Bool
  validChannel : Bool
  inActiveWindow : Bool
  provenanceVerified : Bool
  eta : Nat
  claimedC0 : Nat
  deriving DecidableEq, Repr

structure OpaqueToken where
  orientation : Orientation
  depth : Nat
  claimedC0 : Nat
  claimedEta : Nat
  provenanceVerified : Bool
  deriving DecidableEq, Repr

structure TelemetryEntry where
  claimedC0 : Nat
  claimedEta : Nat
  depth : Nat
  provenanceVerified : Bool
  deriving DecidableEq, Repr

structure KleinState where
  registry : Nat → Bool
  revoked_c0s : Nat → Bool
  trust_log : List TelemetryEntry
  d_neck : Nat

structure TransitionResult where
  orientation : Orientation
  token : OpaqueToken
  next_state : KleinState
  neck_triggered : Bool
  synthetic_payload_bytes : Nat

def isAdmissibleSpend (s : KleinState) (inp : KleinInput) : Bool :=
  inp.validProof &&
  inp.validChannel &&
  inp.inActiveWindow &&
  !(s.registry inp.eta) &&
  !(s.revoked_c0s inp.claimedC0)

/-- Total verification transition mapping every `KleinInput` to an indistinguishable result.
    Never leaks an explicit failure or mutates `registry` on `Shadow`. -/
def transition (s : KleinState) (inp : KleinInput) : TransitionResult :=
  if isAdmissibleSpend s inp then
    let nextReg : Nat → Bool := fun e => if e == inp.eta then true else s.registry e
    let s' : KleinState := { s with registry := nextReg }
    {
      orientation := .Real
      token := {
        orientation := .Real
        depth := 0
        claimedC0 := inp.claimedC0
        claimedEta := inp.eta
        provenanceVerified := inp.provenanceVerified
      }
      next_state := s'
      neck_triggered := false
      synthetic_payload_bytes := 256
    }
  else
    {
      orientation := .Shadow
      token := {
        orientation := .Shadow
        depth := 0
        claimedC0 := inp.claimedC0
        claimedEta := inp.eta
        provenanceVerified := inp.provenanceVerified
      }
      next_state := s
      neck_triggered := false
      synthetic_payload_bytes := 256
    }

/-- Stateless Labyrinth / Neck continuation step. Preserves `registry` across all depths,
    appends SIEM telemetry at `depth >= d_neck`, and only inserts `claimedC0` into `revoked_c0s`
    when `provenanceVerified = true` (`GAP-007` victim `C_0` DoS immunity). -/
def advance_shadow_session (s : KleinState) (tok : OpaqueToken) (_reqPayload : Nat) : TransitionResult :=
  let nextDepth := tok.depth + 1
  match tok.orientation with
  | .Real =>
      {
        orientation := .Real
        token := { tok with depth := nextDepth }
        next_state := s
        neck_triggered := false
        synthetic_payload_bytes := 256
      }
  | .Shadow =>
      let synthLen := 256 * (2 ^ (min nextDepth 5)) + 512 * nextDepth
      let neck := decide (nextDepth >= s.d_neck)
      let nextRevoked : Nat → Bool :=
        if tok.provenanceVerified then
          (fun c => if c == tok.claimedC0 then true else s.revoked_c0s c)
        else
          s.revoked_c0s
      let s' : KleinState :=
        if neck then
          {
            s with
            revoked_c0s := nextRevoked
            trust_log := s.trust_log ++ [{
              claimedC0 := tok.claimedC0,
              claimedEta := tok.claimedEta,
              depth := nextDepth,
              provenanceVerified := tok.provenanceVerified
            }]
          }
        else
          s
      {
        orientation := .Shadow
        token := { tok with depth := nextDepth }
        next_state := s'
        neck_triggered := neck
        synthetic_payload_bytes := synthLen
      }

/-- Iterative multi-step execution of `advance_shadow_session`. -/
def advance_shadow_n : Nat → KleinState → OpaqueToken → (Nat → Nat) → TransitionResult
  | 0, s, tok, _ =>
      {
        orientation := tok.orientation
        token := tok
        next_state := s
        neck_triggered := false
        synthetic_payload_bytes := 256
      }
  | n + 1, s, tok, reqs =>
      let prev := advance_shadow_n n s tok reqs
      advance_shadow_session prev.next_state prev.token (reqs n)

theorem advance_shadow_n_orientation_and_depth (n : Nat) (s : KleinState) (tok : OpaqueToken)
    (reqs : Nat → Nat) (hShadow : tok.orientation = .Shadow) :
    (advance_shadow_n n s tok reqs).orientation = .Shadow ∧
    (advance_shadow_n n s tok reqs).token.orientation = .Shadow ∧
    (advance_shadow_n n s tok reqs).token.depth = tok.depth + n ∧
    (advance_shadow_n n s tok reqs).token.claimedC0 = tok.claimedC0 ∧
    (advance_shadow_n n s tok reqs).token.claimedEta = tok.claimedEta ∧
    (advance_shadow_n n s tok reqs).token.provenanceVerified = tok.provenanceVerified ∧
    (advance_shadow_n n s tok reqs).next_state.d_neck = s.d_neck := by
  induction n generalizing s tok with
  | zero =>
      simp [advance_shadow_n, hShadow]
  | succ k ih =>
      obtain ⟨hOri, hTokOri, hDepth, hC0, hEta, hProv, hNeck⟩ := ih s tok hShadow
      simp only [advance_shadow_n, advance_shadow_session]
      rw [hTokOri]
      refine ⟨rfl, rfl, ?_, hC0, hEta, hProv, ?_⟩
      · simp [hDepth, Nat.add_assoc]
      · cases decide ((advance_shadow_n k s tok reqs).token.depth + 1 >= (advance_shadow_n k s tok reqs).next_state.d_neck) <;>
          simp [hNeck]

/-- **Theorem 1 (`shadow_is_absorbing`)**:
    Once `sigma = Orientation.Shadow`, no finite sequence of `advance_shadow_session` steps
    can ever transition back to `Orientation.Real`. -/
theorem shadow_is_absorbing (n : Nat) (s : KleinState) (tok : OpaqueToken) (reqs : Nat → Nat)
    (hShadow : tok.orientation = .Shadow) :
    (advance_shadow_n n s tok reqs).orientation = .Shadow ∧
    (advance_shadow_n n s tok reqs).token.orientation = .Shadow := by
  have h := advance_shadow_n_orientation_and_depth n s tok reqs hShadow
  exact ⟨h.1, h.2.1⟩

/-- **Theorem 2 (`shadow_zero_registry_pollution`)**:
    For all inadmissible inputs (invalid STARK, mutated channel binding, out-of-window epoch,
    replayed nullifier, or revoked commitment), `transition` flips to `Shadow` and leaves
    `registry` strictly unchanged. -/
theorem shadow_zero_registry_pollution (s : KleinState) (inp : KleinInput)
    (hInvalid : isAdmissibleSpend s inp = false) :
    (transition s inp).orientation = .Shadow ∧
    (transition s inp).next_state.registry = s.registry := by
  simp [transition, hInvalid]

theorem advance_shadow_preserves_registry (n : Nat) (s : KleinState) (tok : OpaqueToken)
    (reqs : Nat → Nat) :
    (advance_shadow_n n s tok reqs).next_state.registry = s.registry := by
  induction n with
  | zero => simp [advance_shadow_n]
  | succ k ih =>
      simp only [advance_shadow_n, advance_shadow_session]
      cases hOri : (advance_shadow_n k s tok reqs).token.orientation
      · simp [ih]
      · by_cases hGate : (advance_shadow_n k s tok reqs).token.depth + 1 >= (advance_shadow_n k s tok reqs).next_state.d_neck
        · simp [hGate, ih]
        · simp [hGate, ih]

/-- **Theorem 3 (`real_single_spend_conservation`)**:
    If `transition` succeeds with `Orientation.Real` for nullifier `inp1.eta`, any subsequent
    `transition` carrying the same `eta` in the resulting state MUST flip to `Orientation.Shadow`
    and leave `registry` untouched. -/
theorem real_single_spend_conservation (s : KleinState) (inp1 inp2 : KleinInput)
    (hReal : (transition s inp1).orientation = .Real)
    (hSameEta : inp2.eta = inp1.eta) :
    (transition (transition s inp1).next_state inp2).orientation = .Shadow ∧
    (transition (transition s inp1).next_state inp2).next_state.registry =
      (transition s inp1).next_state.registry := by
  have hAdm : isAdmissibleSpend s inp1 = true := by
    cases hEq : isAdmissibleSpend s inp1
    · simp [transition, hEq] at hReal
    · rfl
  have hRegBurned : (transition s inp1).next_state.registry inp2.eta = true := by
    simp [transition, hAdm, hSameEta]
  have hNotAdm2 : isAdmissibleSpend (transition s inp1).next_state inp2 = false := by
    simp [isAdmissibleSpend, hRegBurned, Bool.and_false]
  exact shadow_zero_registry_pollution (transition s inp1).next_state inp2 hNotAdm2

theorem advance_shadow_unverified_preserves_revoked_c0s (n : Nat) (s : KleinState) (tok : OpaqueToken)
    (reqs : Nat → Nat) (hShadow : tok.orientation = .Shadow) (hUnauth : tok.provenanceVerified = false) :
    (advance_shadow_n n s tok reqs).next_state.revoked_c0s = s.revoked_c0s := by
  induction n with
  | zero => simp [advance_shadow_n]
  | succ k ih =>
      have hPrev := advance_shadow_n_orientation_and_depth k s tok reqs hShadow
      obtain ⟨_, hTokOri, _, _, _, hProv, _⟩ := hPrev
      simp only [advance_shadow_n, advance_shadow_session, hTokOri, hProv, hUnauth]
      cases decide ((advance_shadow_n k s tok reqs).token.depth + 1 >= (advance_shadow_n k s tok reqs).next_state.d_neck) <;>
        simp [ih]

/-- **Theorem 4 (`unauthenticated_neck_preserves_revoked_c0s`, `GAP-007`)**:
    When `provenanceVerified = false` (garbage/unauthenticated VP carrying a victim `C_0`),
    hitting `D_neck` emits SIEM telemetry while leaving `revoked_c0s` strictly unchanged. -/
theorem unauthenticated_neck_preserves_revoked_c0s (s : KleinState) (tok : OpaqueToken)
    (reqs : Nat → Nat) (k : Nat) (hShadow : tok.orientation = .Shadow)
    (hUnauth : tok.provenanceVerified = false)
    (hReachNeck : tok.depth + (k + 1) >= s.d_neck) :
    let res := advance_shadow_n (k + 1) s tok reqs
    res.neck_triggered = true ∧
    res.next_state.revoked_c0s = s.revoked_c0s ∧
    ∃ entry ∈ res.next_state.trust_log,
      entry.claimedC0 = tok.claimedC0 ∧
      entry.depth = tok.depth + (k + 1) ∧
      entry.provenanceVerified = false := by
  have hPrev := advance_shadow_n_orientation_and_depth k s tok reqs hShadow
  obtain ⟨_, hTokOri, hDepth, hC0, hEta, hProv, hNeckEq⟩ := hPrev
  have hRevPrev := advance_shadow_unverified_preserves_revoked_c0s k s tok reqs hShadow hUnauth
  have hCond : (advance_shadow_n k s tok reqs).token.depth + 1 >= (advance_shadow_n k s tok reqs).next_state.d_neck := by
    omega
  have hDec : decide ((advance_shadow_n k s tok reqs).token.depth + 1 >= (advance_shadow_n k s tok reqs).next_state.d_neck) = true :=
    decide_eq_true hCond
  dsimp
  simp only [advance_shadow_n, advance_shadow_session, hTokOri]
  rw [hDec]
  refine ⟨rfl, ?_, ?_⟩
  · simp [hProv, hUnauth, hRevPrev]
  · refine ⟨{ claimedC0 := tok.claimedC0, claimedEta := tok.claimedEta, depth := tok.depth + (k + 1), provenanceVerified := false }, ?_, rfl, rfl, rfl⟩
    simp [hC0, hEta, hDepth, hProv, hUnauth, Nat.add_assoc]

/-- **Theorem 5 (`neck_revocation_termination`)**:
    When cryptographic issuer provenance actually verified (`provenanceVerified = true`) before a
    post-provenance fault, hitting `D_neck` flags `tok.claimedC0` in `revoked_c0s` and logs SIEM telemetry. -/
theorem neck_revocation_termination (s : KleinState) (tok : OpaqueToken) (reqs : Nat → Nat)
    (k : Nat) (hShadow : tok.orientation = .Shadow)
    (hAuth : tok.provenanceVerified = true)
    (hReachNeck : tok.depth + (k + 1) >= s.d_neck) :
    let res := advance_shadow_n (k + 1) s tok reqs
    res.neck_triggered = true ∧
    res.next_state.revoked_c0s tok.claimedC0 = true ∧
    ∃ entry ∈ res.next_state.trust_log,
      entry.claimedC0 = tok.claimedC0 ∧
      entry.claimedEta = tok.claimedEta ∧
      entry.depth = tok.depth + (k + 1) := by
  have hPrev := advance_shadow_n_orientation_and_depth k s tok reqs hShadow
  obtain ⟨_, hTokOri, hDepth, hC0, hEta, hProv, hNeckEq⟩ := hPrev
  have hCond : (advance_shadow_n k s tok reqs).token.depth + 1 >= (advance_shadow_n k s tok reqs).next_state.d_neck := by
    omega
  have hDec : decide ((advance_shadow_n k s tok reqs).token.depth + 1 >= (advance_shadow_n k s tok reqs).next_state.d_neck) = true :=
    decide_eq_true hCond
  dsimp
  simp only [advance_shadow_n, advance_shadow_session, hTokOri]
  rw [hDec]
  refine ⟨rfl, ?_, ?_⟩
  · simp [hC0, hProv, hAuth]
  · refine ⟨{ claimedC0 := tok.claimedC0, claimedEta := tok.claimedEta, depth := tok.depth + (k + 1), provenanceVerified := true }, ?_, rfl, rfl, rfl⟩
    simp [hC0, hEta, hDepth, hProv, hAuth, Nat.add_assoc]

end TornNoteFormal.KleinBottle
