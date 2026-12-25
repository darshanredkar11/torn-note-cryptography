/-
  TornNoteFormal.SplitNote
  Notes torn in two (`pillars/01-core/src/split-note`): the server's side of every device's book.

  A note can be spent only while the server still holds its Half B, and spending destroys that half.
  Reporting a device stolen destroys every half of its book and the secret that leads to later epochs.

  Proves, over every reachable sequence of spends, epoch changes and theft reports:
  1. `spent_at_most_once`: no note is ever spent twice, with no list of used notes.
  2. `reported_device_never_spends_again`: after a report, nothing that device holds can be spent,
     whatever happens later.
  3. `report_leaves_other_devices_alone`: every other device keeps exactly what it had.
  4. `forgotten_epoch_stays_forgotten`: a half that has left the window never comes back.

  The model covers the server's bookkeeping. That a spend needs both halves' signatures is
  `Authorization.strict_subset_insufficiency`.
-/

namespace TornNoteFormal.SplitNote

structure NoteId where
  epoch : Nat
  number : Nat
  deriving DecidableEq, Repr

/-- `held d n`: the server holds Half B of note `n` of device `d`.
    `leads d`: it still has the secret from which later epochs' halves are derived.
    `spends d n` is a ghost counter. -/
structure State where
  held : Nat → NoteId → Bool
  epoch : Nat → Nat
  leads : Nat → Bool
  spends : Nat → NoteId → Nat

/-- Every device has an enrolled book whose first epoch has not been laid out yet. -/
def State.init : State where
  held := fun _ _ => false
  epoch := fun _ => 0
  leads := fun _ => true
  spends := fun _ _ => 0

def spend (s : State) (d : Nat) (n : NoteId) : State :=
  { s with
    held := fun d' n' => if d' = d ∧ n' = n then false else s.held d' n'
    spends := fun d' n' => if d' = d ∧ n' = n then s.spends d' n' + 1 else s.spends d' n' }

/-- Lay out the next epoch's halves and drop those more than one epoch behind it. -/
def advance (s : State) (d : Nat) : State :=
  { s with
    held := fun d' n => if d' = d then
        (if n.epoch = s.epoch d + 1 then true
         else if s.epoch d ≤ n.epoch then s.held d' n else false)
      else s.held d' n
    epoch := fun d' => if d' = d then s.epoch d + 1 else s.epoch d' }

def report (s : State) (d : Nat) : State :=
  { s with
    held := fun d' n => if d' = d then false else s.held d' n
    leads := fun d' => if d' = d then false else s.leads d' }

inductive Step : State → State → Prop where
  | spend (s : State) (d : Nat) (n : NoteId) (h : s.held d n = true) : Step s (spend s d n)
  | advance (s : State) (d : Nat) (h : s.leads d = true) : Step s (advance s d)
  | report (s : State) (d : Nat) : Step s (report s d)

inductive Steps : State → State → Prop where
  | refl (s : State) : Steps s s
  | tail {s t u : State} : Steps s t → Step t u → Steps s u

/-- A held half is unspent and of an epoch already begun; no epoch still to come has been spent. -/
def Invariant (s : State) : Prop :=
  ∀ d n, s.spends d n ≤ 1 ∧ (s.held d n = true → s.spends d n = 0) ∧ (s.epoch d < n.epoch → s.spends d n = 0) ∧
    (s.held d n = true → n.epoch ≤ s.epoch d)

theorem init_invariant : Invariant State.init := by
  intro d n
  simp [State.init]

theorem step_preserves_invariant {s t : State} (hs : Invariant s) (h : Step s t) : Invariant t := by
  intro d n
  have ⟨h1, h2, h3, h4⟩ := hs d n
  cases h with
  | spend d0 n0 h =>
    by_cases e : d = d0 ∧ n = n0
    · obtain ⟨rfl, rfl⟩ := e
      have hz := h2 h
      have he := h4 h
      refine ⟨?_, ?_, ?_, ?_⟩
      · simp [spend, hz]
      · simp [spend]
      · intro hlt
        simp only [spend] at hlt
        omega
      · simp [spend]
    · simp only [spend, e, ite_false]
      exact ⟨h1, h2, h3, h4⟩
  | advance d0 h =>
    by_cases e : d = d0
    · subst e
      refine ⟨h1, ?_, ?_, ?_⟩
      · intro hh
        by_cases e1 : n.epoch = s.epoch d + 1
        · exact h3 (by omega)
        · by_cases e2 : s.epoch d ≤ n.epoch
          · simp only [advance, e1, e2, ite_true, ite_false] at hh
            exact h2 hh
          · simp [advance, e1, e2] at hh
      · intro hlt
        simp only [advance, ite_true] at hlt
        exact h3 (by omega)
      · intro hh
        simp only [advance, ite_true]
        by_cases e1 : n.epoch = s.epoch d + 1
        · omega
        · by_cases e2 : s.epoch d ≤ n.epoch
          · simp only [advance, e1, e2, ite_true, ite_false] at hh
            have := h4 hh
            omega
          · simp [advance, e1, e2] at hh
    · simp only [advance, e, ite_false]
      exact ⟨h1, h2, h3, h4⟩
  | report d0 =>
    by_cases e : d = d0
    · subst e
      refine ⟨h1, ?_, h3, ?_⟩ <;> simp [report]
    · simp only [report, e, ite_false]
      exact ⟨h1, h2, h3, h4⟩

theorem reachable_invariant {s : State} (h : Steps State.init s) : Invariant s := by
  induction h with
  | refl => exact init_invariant
  | tail _ step ih => exact step_preserves_invariant ih step

/-- **Theorem 1.** No note is ever spent twice. -/
theorem spent_at_most_once {s : State} (h : Steps State.init s) (d : Nat) (n : NoteId) : s.spends d n ≤ 1 :=
  (reachable_invariant h d n).1

/-- Nothing held, and nothing to derive more from. -/
def Dead (s : State) (d : Nat) : Prop := s.leads d = false ∧ ∀ n, s.held d n = false

theorem report_kills (s : State) (d : Nat) : Dead (report s d) d := by
  constructor
  · simp [report]
  · intro n
    simp [report]

theorem dead_stays_dead {s t : State} {d : Nat} (hd : Dead s d) (h : Step s t) :
    Dead t d ∧ ∀ n, t.spends d n = s.spends d n := by
  obtain ⟨hl, hh⟩ := hd
  cases h with
  | spend d0 n0 h =>
    have ne : d ≠ d0 := by
      intro e
      subst e
      rw [hh n0] at h
      exact Bool.noConfusion h
    exact ⟨⟨hl, fun n => by simp [spend, ne, hh n]⟩, fun n => by simp [spend, ne]⟩
  | advance d0 h =>
    have ne : d ≠ d0 := by
      intro e
      subst e
      rw [hl] at h
      exact Bool.noConfusion h
    exact ⟨⟨hl, fun n => by simp [advance, ne, hh n]⟩, fun _ => rfl⟩
  | report d0 =>
    refine ⟨⟨?_, fun n => ?_⟩, fun _ => rfl⟩
    · by_cases e : d = d0 <;> simp [report, e, hl]
    · by_cases e : d = d0 <;> simp [report, e, hh n]

/-- **Theorem 2.** After device `d` is reported stolen, no later sequence of events spends any of its
    notes. -/
theorem reported_device_never_spends_again {s t : State} {d : Nat} (h : Steps (report s d) t) :
    Dead t d ∧ ∀ n, t.spends d n = s.spends d n := by
  induction h with
  | refl => exact ⟨report_kills s d, fun _ => rfl⟩
  | tail _ step ih =>
    have next := dead_stays_dead ih.1 step
    exact ⟨next.1, fun n => (next.2 n).trans (ih.2 n)⟩

/-- **Theorem 3.** A report touches one device only. -/
theorem report_leaves_other_devices_alone (s : State) {d other : Nat} (h : other ≠ d) :
    (report s d).held other = s.held other ∧ (report s d).leads other = s.leads other ∧
      (report s d).spends other = s.spends other := by
  refine ⟨?_, ?_, rfl⟩
  · funext n
    simp [report, h]
  · simp [report, h]

/-- **Theorem 4.** Once a half of an epoch already begun is gone, it never comes back. -/
theorem forgotten_epoch_stays_forgotten {s t : State} {d : Nat} {n : NoteId} (h : Steps s t)
    (begun : n.epoch ≤ s.epoch d) (gone : s.held d n = false) : t.held d n = false ∧ n.epoch ≤ t.epoch d := by
  induction h with
  | refl => exact ⟨gone, begun⟩
  | @tail u v _ step ih =>
    obtain ⟨g, b⟩ := ih
    cases step with
    | spend d0 n0 h =>
      refine ⟨?_, b⟩
      by_cases e : d = d0 ∧ n = n0 <;> simp [spend, e, g]
    | advance d0 h =>
      by_cases e : d = d0
      · subst e
        constructor
        · have : ¬ n.epoch = u.epoch d + 1 := by omega
          simp [advance, this, g]
        · simp only [advance, ite_true]
          omega
      · simp only [advance, e, ite_false]
        exact ⟨g, b⟩
    | report d0 =>
      refine ⟨?_, b⟩
      by_cases e : d = d0 <;> simp [report, e, g]

end TornNoteFormal.SplitNote
