import P256SignedCandidateScan

set_option autoImplicit false

/-! Prefixes of the actual early-stopping scan. A skipped source attempt
still advances the budget, whereas a singleton executes no later source
call. These identities permit adaptive probability laws on actual calls. -/
namespace Cryptopals.P256SignedScanPrefix

open P256SignedCandidateScan

def join {S : Type*} (first later : ScanResult S) : ScanResult S :=
  ⟨later.state, later.candidates, first.observations ++ later.observations⟩

theorem scan_short {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) (short : candidates.length ≤ 1) :
    scan next fuel state candidates = ⟨state, candidates, []⟩ := by
  cases fuel <;> simp only [scan, short, ↓reduceIte]

theorem scan_add {S : Type*} (next : S → Observation × S)
    (first later : Nat) (state : S) (candidates : List Int) :
    scan next (first + later) state candidates =
      join (scan next first state candidates)
        (scan next later (scan next first state candidates).state
          (scan next first state candidates).candidates) := by
  induction first generalizing state candidates with
  | zero => simp only [Nat.zero_add, scan, join, List.nil_append]
  | succ first ih =>
      by_cases short : candidates.length ≤ 1
      · simp only [scan_short next _ state candidates short, join, List.nil_append]
      · cases current : next state with
        | mk observation nextState =>
            simp only [Nat.succ_add, scan, short, ↓reduceIte, current]
            rw [ih]
            rfl

theorem scan_prefix_candidates {S : Type*} (next : S → Observation × S)
    (first later : Nat) (state : S) (candidates : List Int) :
    (scan next (first + later) state candidates).candidates ⊆
      (scan next first state candidates).candidates := by
  rw [scan_add]
  intro digit member
  exact ((scan_membership next later _ _ digit).1 member).1

theorem scan_one_more {S : Type*} (next : S → Observation × S)
    (count : Nat) (state : S) (candidates : List Int) :
    (scan next (count + 1) state candidates).candidates =
      if (scan next count state candidates).candidates.length ≤ 1 then
        (scan next count state candidates).candidates
      else (scan next count state candidates).candidates.filter
        (next (scan next count state candidates).state).1.keeps := by
  rw [scan_add]
  simp only [join, scan]
  split <;> rfl

def retained {S : Type*} (next : S → Observation × S) (state : S)
    (candidates : List Int) (digit : Int) (count : Nat) : Prop :=
  digit ∈ (scan next count state candidates).candidates

def rejectsAt {S : Type*} (next : S → Observation × S) (state : S)
    (candidates : List Int) (actual : Int) (count : Nat) : Prop :=
  retained next state candidates actual count ∧
    1 < (scan next count state candidates).candidates.length ∧
    ¬ (next (scan next count state candidates).state).1.Agrees actual

theorem retained_zero {S : Type*} (next : S → Observation × S) (state : S)
    (candidates : List Int) (digit : Int) :
    retained next state candidates digit 0 ↔ digit ∈ candidates := Iff.rfl

theorem retained_step {S : Type*} (next : S → Observation × S) (state : S)
    (candidates : List Int) (digit : Int) (count : Nat) :
    retained next state candidates digit (count + 1) ↔
      retained next state candidates digit count ∧
        ((scan next count state candidates).candidates.length ≤ 1 ∨
          (next (scan next count state candidates).state).1.Agrees digit) := by
  unfold retained
  rw [scan_one_more]
  split <;> simp_all only [List.mem_filter, keeps_iff, true_or, and_true, false_or]

theorem rejects_at_iff_first_loss {S : Type*} (next : S → Observation × S) (state : S)
    (candidates : List Int) (actual : Int) (count : Nat) :
    rejectsAt next state candidates actual count ↔
      retained next state candidates actual count ∧
        ¬ retained next state candidates actual (count + 1) := by
  rw [retained_step]
  unfold rejectsAt
  constructor
  · rintro ⟨present, running, rejects⟩
    exact ⟨present, fun h => h.2.elim (by omega) rejects⟩
  · rintro ⟨present, lost⟩
    have neither : ¬ ((scan next count state candidates).candidates.length ≤ 1 ∨
        (next (scan next count state candidates).state).1.Agrees actual) :=
      fun h => lost ⟨present, h⟩
    exact ⟨present, by omega, fun h => neither (Or.inr h)⟩

theorem lost_iff_rejected {S : Type*} (next : S → Observation × S) (state : S)
    (candidates : List Int) (actual : Int) (included : actual ∈ candidates) (count : Nat) :
    ¬ retained next state candidates actual count ↔
      ∃ index < count, rejectsAt next state candidates actual index := by
  induction count with
  | zero => simp only [retained_zero, included, not_true_eq_false, Nat.not_lt_zero, false_and, exists_false]
  | succ count ih =>
      constructor
      · intro lost
        by_cases prior : retained next state candidates actual count
        · exact ⟨count, by omega, (rejects_at_iff_first_loss _ _ _ _ _).2 ⟨prior, lost⟩⟩
        · obtain ⟨index, within, rejects⟩ := ih.1 prior
          exact ⟨index, by omega, rejects⟩
      · rintro ⟨index, within, rejects⟩
        by_cases before : index < count
        · have prior := ih.2 ⟨index, before, rejects⟩
          exact fun h => prior ((retained_step _ _ _ _ _).1 h).1
        · have same : index = count := by omega
          exact ((rejects_at_iff_first_loss _ _ _ _ _).1 (same ▸ rejects)).2

def survives {S : Type*} (next : S → Observation × S) (state : S)
    (candidates : List Int) (actual rival : Int) (count : Nat) : Prop :=
  retained next state candidates actual count ∧ retained next state candidates rival count

def distinguishesAt {S : Type*} (next : S → Observation × S) (state : S)
    (candidates : List Int) (actual rival : Int) (count : Nat) : Prop :=
  survives next state candidates actual rival count ∧
    (next (scan next count state candidates).state).1.Agrees actual ∧
    ¬ (next (scan next count state candidates).state).1.Agrees rival

theorem two_distinct_members_force_running (values : List Int) (actual rival : Int)
    (present : actual ∈ values) (other : rival ∈ values) (different : rival ≠ actual) :
    1 < values.length := by
  cases values with
  | nil => simp at present
  | cons head tail =>
      cases tail with
      | nil => simp only [List.mem_singleton] at present other; exact False.elim (different (other.trans present.symm))
      | cons second rest => simp only [List.length_cons]; omega

theorem survival_step {S : Type*} (next : S → Observation × S) (state : S)
    (candidates : List Int) (actual rival : Int) (different : rival ≠ actual) (count : Nat) :
    survives next state candidates actual rival (count + 1) ↔
      survives next state candidates actual rival count ∧
        (next (scan next count state candidates).state).1.Agrees actual ∧
        (next (scan next count state candidates).state).1.Agrees rival := by
  constructor
  · rintro ⟨trueLater, rivalLater⟩
    obtain ⟨trueNow, trueStep⟩ := (retained_step _ _ _ _ _).1 trueLater
    obtain ⟨rivalNow, rivalStep⟩ := (retained_step _ _ _ _ _).1 rivalLater
    have running := two_distinct_members_force_running _ actual rival trueNow rivalNow different
    exact ⟨⟨trueNow, rivalNow⟩, trueStep.resolve_left (by omega), rivalStep.resolve_left (by omega)⟩
  · rintro ⟨⟨trueNow, rivalNow⟩, trueStep, rivalStep⟩
    exact ⟨(retained_step _ _ _ _ _).2 ⟨trueNow, Or.inr trueStep⟩,
      (retained_step _ _ _ _ _).2 ⟨rivalNow, Or.inr rivalStep⟩⟩

theorem survival_nested {S : Type*} (next : S → Observation × S) (state : S)
    (candidates : List Int) (actual rival : Int) (count : Nat) :
    survives next state candidates actual rival (count + 1) →
      survives next state candidates actual rival count := by
  rintro ⟨first, second⟩
  exact ⟨((retained_step _ _ _ _ _).1 first).1, ((retained_step _ _ _ _ _).1 second).1⟩

theorem distinction_excludes_next_survival {S : Type*} (next : S → Observation × S)
    (state : S) (candidates : List Int) (actual rival : Int) (different : rival ≠ actual) (count : Nat)
    (distinction : distinguishesAt next state candidates actual rival count) :
    ¬ survives next state candidates actual rival (count + 1) := by
  intro later
  exact distinction.2.2 ((survival_step _ _ _ _ _ different _).1 later).2.2

theorem distinction_requires_available_attempt {S : Type*} (next : S → Observation × S)
    (state : S) (candidates : List Int) (actual rival : Int) (count : Nat)
    (distinction : distinguishesAt next state candidates actual rival count) :
    (next (scan next count state candidates).state).1.available = true := by
  by_contra absent
  exact distinction.2.2 (fun present => False.elim (absent present))

end Cryptopals.P256SignedScanPrefix
