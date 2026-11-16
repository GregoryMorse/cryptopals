import P256SignedScanPrefix
import P256SignedRecoveryWord

set_option autoImplicit false

/-! Exact failure events for the signed controller. The first bad stage
has a correct preceding prefix. Its two causes are true-label loss and a
remaining rival, both defined from the actual early-stopping scan. -/
namespace Cryptopals.P256SignedFailureEvents

open P256SignedCandidateScan P256SignedScanPrefix
open P256SignedRecovery P256SignedRecoveryWord

def LocalGood {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator actual : Int) (rest : List Int) : Prop :=
  let result := stageScan order budget source state known accumulator
  (∀ observation ∈ result.observations, observation.Agrees actual) ∧
    (rest ≠ [] → ∀ rival ∈ stageCandidates order known accumulator, rival ≠ actual →
      ∃ observation ∈ result.observations, ¬ observation.Agrees rival)

def BadScan {S : Type*} (next : S → Observation × S) (budget : Nat)
    (state : S) (candidates : List Int) (actual : Int) : Prop :=
  (¬ retained next state candidates actual budget) ∨
    ∃ rival ∈ candidates, rival ≠ actual ∧ survives next state candidates actual rival budget

theorem bad_scan_iff_not_singleton {S : Type*} (next : S → Observation × S)
    (budget : Nat) (state : S) (candidates : List Int) (actual : Int)
    (included : actual ∈ candidates) (unique : candidates.Nodup) :
    BadScan next budget state candidates actual ↔
      (scan next budget state candidates).candidates ≠ [actual] := by
  classical
  constructor
  · intro bad equal
    rcases bad with lost | ⟨rival, _, different, both⟩
    · exact lost (by simp only [retained, equal, List.mem_singleton])
    · exact different (by simpa only [retained, equal, List.mem_singleton] using both.2)
  · intro different
    by_cases lost : ¬ retained next state candidates actual budget
    · exact Or.inl lost
    · have present : retained next state candidates actual budget := not_not.mp lost
      have truth := ((scan_membership next budget state candidates actual).1 present).2
      have notSeparated : ¬ (∀ rival ∈ candidates, rival ≠ actual →
          ∃ observation ∈ (scan next budget state candidates).observations,
            ¬ observation.Agrees rival) := by
        intro separates
        exact different (separated_scan_is_singleton next budget state candidates actual unique included truth separates)
      push Not at notSeparated
      obtain ⟨rival, member, unequal, allAgree⟩ := notSeparated
      exact Or.inr ⟨rival, member, unequal, present,
        (scan_membership next budget state candidates rival).2 ⟨member, allAgree⟩⟩

theorem local_bad_iff_bad_scan {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator actual : Int) (rest : List Int)
    (nonfinal : rest ≠ []) (included : actual ∈ stageCandidates order known accumulator) :
    ¬ LocalGood order budget source state known accumulator actual rest ↔
      BadScan (fun current => source current known) budget state
        (stageCandidates order known accumulator) actual := by
  classical
  let next := fun current => source current known
  let candidates := stageCandidates order known accumulator
  change ¬ ((∀ observation ∈ (scan next budget state candidates).observations, observation.Agrees actual) ∧
    (rest ≠ [] → ∀ rival ∈ candidates, rival ≠ actual →
      ∃ observation ∈ (scan next budget state candidates).observations, ¬ observation.Agrees rival)) ↔ _
  constructor
  · intro bad
    by_cases lost : ¬ retained next state candidates actual budget
    · exact Or.inl lost
    · have present := not_not.mp lost
      have truth := ((scan_membership next budget state candidates actual).1 present).2
      have rivals : ¬ (∀ rival ∈ candidates, rival ≠ actual →
          ∃ observation ∈ (scan next budget state candidates).observations, ¬ observation.Agrees rival) :=
        fun separates => bad ⟨truth, fun _ => separates⟩
      push Not at rivals
      obtain ⟨rival, member, different, allAgree⟩ := rivals
      exact Or.inr ⟨rival, member, different, present,
        (scan_membership next budget state candidates rival).2 ⟨member, allAgree⟩⟩
  · intro bad good
    have trueRetained := (scan_membership next budget state candidates actual).2 ⟨included, good.1⟩
    rcases bad with lost | ⟨rival, member, different, both⟩
    · exact lost trueRetained
    · obtain ⟨observation, used, rejects⟩ := good.2 nonfinal rival member different
      exact rejects (((scan_membership next budget state candidates rival).1 both.2).2 observation used)

theorem bad_scan_has_call_or_rival {S : Type*} (next : S → Observation × S)
    (budget : Nat) (state : S) (candidates : List Int) (actual : Int)
    (included : actual ∈ candidates) :
    BadScan next budget state candidates actual ↔
      (∃ index < budget, rejectsAt next state candidates actual index) ∨
        ∃ rival ∈ candidates, rival ≠ actual ∧ survives next state candidates actual rival budget := by
  unfold BadScan
  rw [lost_iff_rejected next state candidates actual included budget]

theorem unresolved_rival_consumes_all_attempts {S : Type*} (next : S → Observation × S)
    (budget : Nat) (state : S) (candidates : List Int) (actual rival : Int)
    (different : rival ≠ actual) (remaining : survives next state candidates actual rival budget) :
    (scan next budget state candidates).observations.length = budget :=
  unresolved_uses_full_budget next budget state candidates
    (by have := two_distinct_members_force_running _ actual rival remaining.1 remaining.2 different; omega)

theorem good_along_cons {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator actual : Int) (rest : List Int) :
    GoodAlong order budget source state known accumulator (actual :: rest) ↔
      ready order known accumulator (actual :: rest) = true ∨
        LocalGood order budget source state known accumulator actual rest ∧
          GoodAlong order budget source (stageScan order budget source state known accumulator).state
            (known ++ [actual]) (extend accumulator actual) rest := by
  cases early : ready order known accumulator (actual :: rest) <;>
    simp only [GoodAlong, early, Bool.false_eq_true, ↓reduceIte, false_or, true_or, LocalGood, and_assoc]

def firstBadAt {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) : S → List Int → Int → List Int → Nat → Prop
  | _, _, _, [], _ => False
  | state, known, accumulator, actual :: rest, 0 =>
      ready order known accumulator (actual :: rest) ≠ true ∧
        ¬ LocalGood order budget source state known accumulator actual rest
  | state, known, accumulator, actual :: rest, index + 1 =>
      ready order known accumulator (actual :: rest) ≠ true ∧
        LocalGood order budget source state known accumulator actual rest ∧
          firstBadAt order budget source (stageScan order budget source state known accumulator).state
            (known ++ [actual]) (extend accumulator actual) rest index

theorem bad_data_has_first_bad_stage {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator : Int) (word : List Int)
    (bad : ¬ GoodAlong order budget source state known accumulator word) :
    ∃ index < word.length, firstBadAt order budget source state known accumulator word index := by
  classical
  induction word generalizing state known accumulator with
  | nil => exact False.elim (bad trivial)
  | cons actual rest ih =>
      have noEarly : ready order known accumulator (actual :: rest) ≠ true :=
        fun early => bad ((good_along_cons _ _ _ _ _ _ _ _).2 (Or.inl early))
      by_cases stageGood : LocalGood order budget source state known accumulator actual rest
      · have later : ¬ GoodAlong order budget source (stageScan order budget source state known accumulator).state
            (known ++ [actual]) (extend accumulator actual) rest :=
          fun good => bad ((good_along_cons _ _ _ _ _ _ _ _).2 (Or.inr ⟨stageGood, good⟩))
        obtain ⟨index, within, first⟩ := ih _ _ _ later
        exact ⟨index + 1, by simpa only [List.length_cons] using Nat.succ_lt_succ within, noEarly, stageGood, first⟩
      · exact ⟨0, by simp, noEarly, stageGood⟩

theorem first_bad_stage_requires_bad_data {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator : Int) (word : List Int) (index : Nat)
    (first : firstBadAt order budget source state known accumulator word index) :
    ¬ GoodAlong order budget source state known accumulator word := by
  induction word generalizing state known accumulator index with
  | nil => exact False.elim first
  | cons actual rest ih =>
      intro good
      rcases (good_along_cons _ _ _ _ _ _ _ _).1 good with early | ⟨stageGood, later⟩
      · cases index <;> exact first.1 early
      · cases index with
        | zero => exact first.2 stageGood
        | succ index => exact ih _ _ _ index first.2.2 later

theorem bad_data_iff_first_bad_stage {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator : Int) (word : List Int) :
    ¬ GoodAlong order budget source state known accumulator word ↔
      ∃ index < word.length, firstBadAt order budget source state known accumulator word index := by
  constructor
  · exact bad_data_has_first_bad_stage order budget source state known accumulator word
  · rintro ⟨index, _, first⟩
    exact first_bad_stage_requires_bad_data order budget source state known accumulator word index first

end Cryptopals.P256SignedFailureEvents
