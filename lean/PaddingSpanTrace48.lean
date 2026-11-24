import PaddingWholeWork47
import PaddingQuotientSpan48

set_option autoImplicit false

namespace Cryptopals.PaddingSpanTrace48
open PaddingSourceController PaddingOracleSourceTrace
open PaddingWholeWork47 PaddingQuotientSpan48
open PaddingRefinementWork47

/-- Sum the per-step interval-width caps over the actual recorded states. -/
def spanProposalsAlong (modulus b : Int) (state : State) : List Step → Nat
  | [] => 0
  | step :: rest =>
      spanBudget state.intervals step.multiplier modulus b +
        spanProposalsAlong modulus b (nextState state step) rest

def spanSortSquaresAlong (modulus b : Int) (state : State) : List Step → Nat
  | [] => 0
  | step :: rest =>
      let cap := spanBudget state.intervals step.multiplier modulus b
      cap * cap + spanSortSquaresAlong modulus b (nextState state step) rest

/-- Every genuine source-execution trace inherits width-sensitive caps for
    explicit quotient enumeration, insertion sorting and merge input touches.
    The caps refer to actual intermediate intervals and multipliers. -/
theorem source_execution_span_work_le (accepts : Int → Prop)
    (modulus b : Int) (final state : State) (steps : List Step)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : IntervalDomain b state.intervals)
    (execution : SourceExecution accepts modulus b final state steps) :
    proposalsAlong modulus b state steps ≤
        spanProposalsAlong modulus b state steps ∧
      sortComparisonsAlong modulus b state steps ≤
        spanSortSquaresAlong modulus b state steps ∧
      mergePassesAlong modulus b state steps ≤
        spanProposalsAlong modulus b state steps := by
  induction steps generalizing state with
  | nil => simp [proposalsAlong, sortComparisonsAlong, mergePassesAlong,
      spanProposalsAlong, spanSortSquaresAlong]
  | cons step rest induction =>
      change _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ at execution
      obtain ⟨_, positiveHit, _, _, _, afterEq, _, later⟩ := execution
      have positiveModulus : 0 < modulus := by omega
      have valid : ∀ interval ∈ state.intervals,
          interval.1 ≤ interval.2 := by
        intro interval member
        exact (domain interval member).2.1
      have head := refine_work_le_span_budget state.intervals
        step.multiplier modulus b valid (by omega) positiveModulus positiveB
      have headProposals := proposal_count_le_span_budget state.intervals
        step.multiplier modulus b valid (by omega) positiveModulus positiveB
      have nextDomain : IntervalDomain b (nextState state step).intervals := by
        change IntervalDomain b step.after
        rw [afterEq]
        exact refine_domain b modulus step.multiplier state.intervals domain
      have tail := induction (nextState state step) nextDomain later
      have headMerge := mergePassesAlong_le_proposalsAlong modulus b state
        (step :: rest)
      simp only [proposalsAlong, sortComparisonsAlong, mergePassesAlong,
        spanProposalsAlong, spanSortSquaresAlong] at tail ⊢
      exact ⟨Nat.add_le_add headProposals tail.1,
        Nat.add_le_add head.2 tail.2.1,
        Nat.le_trans headMerge (Nat.add_le_add headProposals tail.1)⟩

/-- Specialization to every execution of the repository's Lean controller.
    The remaining step is to bound these path-sensitive sums by practical
    input-only expressions on the intended challenge domain. -/
theorem run_span_work_le (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state) :
    proposalsAlong modulus b state (run oracle modulus b state fuel).steps ≤
        spanProposalsAlong modulus b state (run oracle modulus b state fuel).steps ∧
      sortComparisonsAlong modulus b state
        (run oracle modulus b state fuel).steps ≤
          spanSortSquaresAlong modulus b state
            (run oracle modulus b state fuel).steps ∧
      mergePassesAlong modulus b state
        (run oracle modulus b state fuel).steps ≤
          spanProposalsAlong modulus b state
            (run oracle modulus b state fuel).steps := by
  exact source_execution_span_work_le (fun value => oracle value = true)
    modulus b (run oracle modulus b state fuel).state state
    (run oracle modulus b state fuel).steps positiveB threeB domain.1
    (run_spec oracle modulus b state fuel).1

end Cryptopals.PaddingSpanTrace48
