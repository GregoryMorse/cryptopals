import PaddingAdaptiveProgressConditional47
import PaddingMergedSeparation47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingAdaptiveFinalReadout47

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceController PaddingCandidateDescent47
open PaddingAdaptiveResumeJoin47 PaddingSampledIntervals47
open PaddingAdaptiveProgressConditional47 PaddingSignedMultiReadout47
open PaddingMergedSeparation47

theorem interval_lower_candidate (b : Int) (intervals : List Interval)
    (interval : Interval) (domain : IntervalDomain b intervals)
    (member : interval ∈ intervals) :
    interval.1 ∈ candidates b intervals := by
  classical
  have bounds := domain interval member
  apply Finset.mem_filter.mpr
  constructor
  · exact Finset.mem_Ico.mpr ⟨bounds.1, by omega⟩
  · exact ⟨interval, member, by dsimp [Contains]; omega⟩

/-- Domain-valid separated intervals cannot contain a redundant component
when their represented finite candidate set is a singleton. -/
theorem singleton_list_of_candidates (b message : Int)
    (intervals : List Interval) (domain : IntervalDomain b intervals)
    (separated : SignedSeparated intervals)
    (unique : candidates b intervals = {message}) :
    intervals = [(message, message)] := by
  classical
  cases intervals with
  | nil =>
    have member : message ∈ candidates b [] := by
      rw [unique]
      simp
    have contained := (Finset.mem_filter.mp member).2
    simp [ContainsAny] at contained
  | cons first rest =>
    have firstEqual : first = (message, message) := by
      simpa using head_of_singleton_candidates b message (first :: rest)
        domain unique
    cases rest with
    | nil => simp [firstEqual]
    | cons second tail =>
      have secondMember : second ∈ first :: second :: tail := by simp
      have lowerMember := interval_lower_candidate b
        (first :: second :: tail) second domain secondMember
      have secondLow : second.1 = message := by
        exact Finset.mem_singleton.mp (by simpa only [unique] using lowerMember)
      have parts := List.pairwise_cons.mp separated
      have apart := parts.1 second (by simp)
      rw [firstEqual] at apart
      omega

theorem source_execution_separated (accepts : Int → Prop)
    (modulus b : Int) (final state : State) (steps : List Step)
    (initial : SignedSeparated state.intervals)
    (execution : SourceExecution accepts modulus b final state steps) :
    SignedSeparated final.intervals := by
  induction steps generalizing state with
  | nil =>
    change state = final at execution
    subst final
    exact initial
  | cons step rest ih =>
    change _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ at execution
    obtain ⟨_, _, _, _, _, afterEqual, _, later⟩ := execution
    have nextSeparated : SignedSeparated (nextState state step).intervals := by
      change SignedSeparated step.after
      rw [afterEqual]
      exact refine_separated state.intervals step.multiplier modulus b
    exact ih (nextState state step) nextSeparated later

theorem run_separating_final_readout (oracle : Int → Bool)
    (message modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (initialSeparated : SignedSeparated state.intervals)
    (retained : message ∈ candidates b state.intervals)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (separating : SeparatingTrace modulus b state
      (run oracle modulus b state fuel).steps)
    (enough : (candidates b state.intervals).card ≤
      (run oracle modulus b state fuel).steps.length + 1) :
    readout (run oracle modulus b state fuel).state.intervals = some message := by
  have final := run_domain_and_retains oracle message modulus b state fuel
    positiveB threeB domain retained honest
  have separated := source_execution_separated
    (fun multiplier => oracle multiplier = true) modulus b
    (run oracle modulus b state fuel).state state
    (run oracle modulus b state fuel).steps initialSeparated
    (run_spec oracle modulus b state fuel).1
  have unique := run_separating_reaches_singleton oracle message modulus b
    state fuel positiveB threeB domain retained honest separating enough
  have exactList := singleton_list_of_candidates b message
    (run oracle modulus b state fuel).state.intervals final.1.1 separated unique
  rw [exactList]
  simp [readout]

/-- Recheck the interval state after a fuel cutoff. This adds no oracle query
and catches a singleton created by the last permitted transition. -/
def postRunReadout (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat) : Option Int :=
  let result := run oracle modulus b state fuel
  match result.answer with
  | some value => some value
  | none => readout result.state.intervals

theorem post_run_recovers_after_separating (oracle : Int → Bool)
    (message modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (initialSeparated : SignedSeparated state.intervals)
    (retained : message ∈ candidates b state.intervals)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (separating : SeparatingTrace modulus b state
      (run oracle modulus b state fuel).steps)
    (enough : (candidates b state.intervals).card ≤
      (run oracle modulus b state fuel).steps.length + 1) :
    postRunReadout oracle modulus b state fuel = some message := by
  classical
  have parts := Finset.mem_filter.mp retained
  have messageNonnegative : 0 ≤ message := by
    have range := Finset.mem_Ico.mp parts.1
    omega
  have positiveModulus : 0 < modulus := by omega
  cases answer : (run oracle modulus b state fuel).answer with
  | some value =>
    have equal := run_recovers oracle message value modulus b state fuel
      messageNonnegative positiveModulus positiveB threeB parts.2 honest answer
    subst value
    simp [postRunReadout, answer]
  | none =>
    have final := run_separating_final_readout oracle message modulus b
      state fuel positiveB threeB domain initialSeparated retained honest
      separating enough
    simp [postRunReadout, answer, final]

end Cryptopals.PaddingAdaptiveFinalReadout47
