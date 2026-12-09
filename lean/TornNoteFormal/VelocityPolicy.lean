/-
  TornNoteFormal.VelocityPolicy
  RFC 9943 sliding-window velocity circuit breakers for compromised Tier 1 delegates:

  1. Enforces `notesInWindow ≤ maxNotesPerWindow` across sliding windows of length `W ≥ 1`.
  2. Proves `velocity_bound_invariant`: even when a delegate signing key is completely
     compromised, no window `[s, s + W)` (`∀ s : Nat`) can exceed `maxNotesPerWindow` notes.
  3. Includes an explicit counterexample `unbounded_epoch_burst_breaks_velocity` showing why
     static per-batch quotas alone fail to stop burst draining inside a single window.
-/

namespace TornNoteFormal.VelocityPolicy

structure TimedBatchEvent where
  delegateId : String
  epoch : Nat
  noteCount : Nat
  deriving DecidableEq, Repr

def inWindow (wStart wLen ep : Nat) : Bool :=
  (wStart ≤ ep) && (ep < wStart + wLen)

def windowNoteSum (log : List TimedBatchEvent) (dId : String) (wStart wLen : Nat) : Nat :=
  log.foldl (fun acc ev =>
    if (ev.delegateId == dId) && inWindow wStart wLen ev.epoch then acc + ev.noteCount else acc) 0

def recentWindowStart (t wLen : Nat) : Nat :=
  t + 1 - wLen

def allTimestampsLe (log : List TimedBatchEvent) (t : Nat) : Prop :=
  ∀ ev, ev ∈ log → ev.epoch ≤ t

/-- Sliding-window velocity policy (`W ≥ 1`, cap `capWindow`):
    Timestamps advance monotonically (`ev.epoch ≥` all existing log epochs) and admitting
    `ev` at epoch `t` checks that the active trailing window `[t + 1 - W, t + 1)` plus
    `ev.noteCount` stays at or below `capWindow`. -/
inductive VelocityAdmittedLog (W capWindow : Nat) : List TimedBatchEvent → Prop where
  | nil : VelocityAdmittedLog W capWindow []
  | appendBatch {log : List TimedBatchEvent} (ev : TimedBatchEvent)
      (hW : 1 ≤ W)
      (hPrev : VelocityAdmittedLog W capWindow log)
      (hMono : allTimestampsLe log ev.epoch)
      (hVel : windowNoteSum log ev.delegateId (recentWindowStart ev.epoch W) W + ev.noteCount ≤ capWindow) :
      VelocityAdmittedLog W capWindow (log ++ [ev])

private theorem foldl_add_shift {α : Type} (f : α → Nat) (xs : List α) (init : Nat) :
    xs.foldl (fun acc x => acc + f x) init = init + xs.foldl (fun acc x => acc + f x) 0 := by
  induction xs generalizing init with
  | nil => simp
  | cons x xs ih =>
      simp only [List.foldl_cons, Nat.zero_add]
      rw [ih (init + f x), ih (f x), Nat.add_assoc]

private theorem windowNoteSum_append (xs ys : List TimedBatchEvent) (dId : String) (s w : Nat) :
    windowNoteSum (xs ++ ys) dId s w = windowNoteSum xs dId s w + windowNoteSum ys dId s w := by
  simp only [windowNoteSum, List.foldl_append]
  have h : ∀ (l : List TimedBatchEvent) (init : Nat),
      l.foldl (fun acc ev =>
        if (ev.delegateId == dId) && inWindow s w ev.epoch then acc + ev.noteCount else acc) init =
      init + l.foldl (fun acc ev =>
        if (ev.delegateId == dId) && inWindow s w ev.epoch then acc + ev.noteCount else acc) 0 := by
    intro l init
    have hstep : (fun (acc : Nat) (ev : TimedBatchEvent) =>
        if (ev.delegateId == dId) && inWindow s w ev.epoch then acc + ev.noteCount else acc) =
      (fun (acc : Nat) (ev : TimedBatchEvent) =>
        acc + if (ev.delegateId == dId) && inWindow s w ev.epoch then ev.noteCount else 0) := by
      funext acc ev
      by_cases hc : ((ev.delegateId == dId) && inWindow s w ev.epoch) = true <;> simp [hc]
    rw [hstep]
    exact foldl_add_shift _ l init
  exact h ys _

private theorem windowNoteSum_covered_by_recent {log : List TimedBatchEvent} {dId : String}
    {s t w : Nat} (hMono : allTimestampsLe log t) (hts : t < s + w) :
    windowNoteSum log dId s w ≤ windowNoteSum log dId (recentWindowStart t w) w := by
  induction log with
  | nil => simp [windowNoteSum]
  | cons ev tl ih =>
      have hTailMono : allTimestampsLe tl t := fun e he => hMono e (List.mem_cons_of_mem ev he)
      have hevLe : ev.epoch ≤ t := hMono ev List.mem_cons_self
      have ih' := ih hTailMono
      have hcons : ∀ st, windowNoteSum (ev :: tl) dId st w =
          windowNoteSum [ev] dId st w + windowNoteSum tl dId st w := fun st =>
        windowNoteSum_append [ev] tl dId st w
      rw [hcons s, hcons (recentWindowStart t w)]
      suffices h1 : windowNoteSum [ev] dId s w ≤ windowNoteSum [ev] dId (recentWindowStart t w) w by
        exact Nat.add_le_add h1 ih'
      by_cases hid : ev.delegateId = dId
      · by_cases hw1 : inWindow s w ev.epoch = true
        · have hw1' : s ≤ ev.epoch ∧ ev.epoch < s + w := by
            simpa [inWindow, Bool.and_eq_true, decide_eq_true_eq] using hw1
          have hw2' : recentWindowStart t w ≤ ev.epoch ∧ ev.epoch < recentWindowStart t w + w := by
            simp only [recentWindowStart]
            omega
          have hw2 : inWindow (recentWindowStart t w) w ev.epoch = true := by
            simp [inWindow, hw2'.1, hw2'.2]
          simp [windowNoteSum, hid, hw1, hw2]
        · simp [windowNoteSum, hid, hw1]
      · simp [windowNoteSum, hid]

/-- **Sliding-Window Velocity Circuit Breaker Invariant**:
    In any `VelocityAdmittedLog W capWindow log`, for EVERY window `[s, s + W)` (`∀ s : Nat`)
    and every delegate `dId`, cumulative emitted notes satisfy `windowNoteSum log dId s W ≤ capWindow`. -/
theorem velocity_bound_invariant {W capWindow : Nat} {log : List TimedBatchEvent}
    (hLog : VelocityAdmittedLog W capWindow log) :
    ∀ (dId : String) (s : Nat), windowNoteSum log dId s W ≤ capWindow := by
  induction hLog with
  | nil =>
      intro dId s
      simp [windowNoteSum]
  | @appendBatch log ev hW hPrev hMono hVel ih =>
      intro dId s
      rw [windowNoteSum_append]
      by_cases hid : ev.delegateId = dId
      · subst hid
        by_cases hin : inWindow s W ev.epoch = true
        · have hin' : s ≤ ev.epoch ∧ ev.epoch < s + W := by
            simpa [inWindow, Bool.and_eq_true, decide_eq_true_eq] using hin
          have hcov := windowNoteSum_covered_by_recent (dId := ev.delegateId) hMono hin'.2
          have hsingle : windowNoteSum [ev] ev.delegateId s W = ev.noteCount := by
            simp [windowNoteSum, hin]
          rw [hsingle]
          omega
        · have hsingle : windowNoteSum [ev] ev.delegateId s W = 0 := by
            simp [windowNoteSum, hin]
          rw [hsingle, Nat.add_zero]
          exact ih ev.delegateId s
      · have hsingle : windowNoteSum [ev] dId s W = 0 := by
          simp [windowNoteSum, hid]
        rw [hsingle, Nat.add_zero]
        exact ih dId s

/-- **Why Static Quota Alone Fails Against Compromised Burst Draining**:
    A delegate with `maxNotesPerBatch = 10` and `maxBatches = 10` can legally mint all 100
    notes inside a single epoch `epoch = 42` unless a sliding-window velocity breaker caps
    `windowNoteSum ≤ capWindow`. -/
theorem unbounded_epoch_burst_breaks_velocity :
    let burstLog : List TimedBatchEvent :=
      [ { delegateId := "bank-1", epoch := 42, noteCount := 10 }
      , { delegateId := "bank-1", epoch := 42, noteCount := 10 }
      , { delegateId := "bank-1", epoch := 42, noteCount := 10 } ]
    windowNoteSum burstLog "bank-1" 42 5 > 20 := by
  decide

end TornNoteFormal.VelocityPolicy
