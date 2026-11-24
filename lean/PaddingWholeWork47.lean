import PaddingWholeMultiplierCap47

set_option autoImplicit false

namespace Cryptopals.PaddingWholeWork47

open PaddingOracleSourceTrace PaddingSourceController
open PaddingRefinementWork47 PaddingMultiLinearWork47
open PaddingMergedComponentBound47 PaddingRunStepBudget47
open PaddingWholeMultiplierCap47

/-- Exact number of quotient positions enumerated by the executable raw
    refinements along a recorded source trace. -/
def proposalsAlong (modulus b : Int) (state : State) : List Step → Nat
  | [] => 0
  | step :: rest =>
      proposalCount state.intervals step.multiplier modulus b +
        proposalsAlong modulus b (nextState state step) rest

/-- Number of comparisons made by the measured insertion sorts over the same
    trace, excluding the later linear merge pass. -/
def sortComparisonsAlong (modulus b : Int) (state : State) : List Step → Nat
  | [] => 0
  | step :: rest =>
      (sortMeasured (PaddingOracleHostRefine.rawRefine state.intervals
        step.multiplier modulus b)).2 +
        sortComparisonsAlong modulus b (nextState state step) rest

/-- Exact number of input intervals passed to the executable merge fold along
    a source trace. Each such invocation performs at most one touch comparison. -/
def mergePassesAlong (modulus b : Int) (state : State) : List Step → Nat
  | [] => 0
  | step :: rest =>
      (PaddingOracleHostMerge.sortIntervals
        (PaddingOracleHostRefine.rawRefine state.intervals
          step.multiplier modulus b)).length +
        mergePassesAlong modulus b (nextState state step) rest

theorem mergePassesAlong_le_proposalsAlong (modulus b : Int)
    (state : State) (steps : List Step) :
    mergePassesAlong modulus b state steps ≤
      proposalsAlong modulus b state steps := by
  induction steps generalizing state with
  | nil => simp [mergePassesAlong, proposalsAlong]
  | cons step rest ih =>
    have sorted := sortIntervals_length
      (PaddingOracleHostRefine.rawRefine state.intervals
        step.multiplier modulus b)
    have raw := rawRefine_length_le state.intervals
      step.multiplier modulus b
    have tail := ih (nextState state step)
    simp only [mergePassesAlong, proposalsAlong]
    omega

theorem source_execution_work_le (accepts : Int → Prop)
    (modulus b capValue : Int) (final state : State) (steps : List Step)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : IntervalDomain b state.intervals)
    (initialBound : state.intervals.length ≤ b.toNat)
    (multipliers : ∀ step ∈ steps, step.multiplier ≤ capValue)
    (execution : SourceExecution accepts modulus b final state steps) :
    let unit := b.toNat * (capValue.toNat + 1)
    proposalsAlong modulus b state steps ≤ steps.length * unit ∧
      sortComparisonsAlong modulus b state steps ≤
        steps.length * (unit * unit) := by
  induction steps generalizing state with
  | nil => simp [proposalsAlong, sortComparisonsAlong]
  | cons step rest ih =>
    change _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ at execution
    obtain ⟨_, positiveHit, _, _, _, afterEq, _, later⟩ := execution
    have hitLe := multipliers step (by simp)
    have hitNat : step.multiplier.toNat + 1 ≤ capValue.toNat + 1 := by
      omega
    have raw := interval_list_proposal_count_bound state.intervals b
      modulus step.multiplier positiveB threeB domain (by omega)
    let unit := b.toNat * (capValue.toNat + 1)
    have headCount : proposalCount state.intervals step.multiplier modulus b ≤
        unit :=
      Nat.le_trans raw (Nat.mul_le_mul initialBound hitNat)
    have headSort :
        (sortMeasured (PaddingOracleHostRefine.rawRefine state.intervals
          step.multiplier modulus b)).2 ≤ unit * unit :=
      Nat.le_trans (refine_sort_comparisons_le state.intervals
        step.multiplier modulus b) (Nat.mul_le_mul headCount headCount)
    have nextDomain : IntervalDomain b (nextState state step).intervals := by
      change IntervalDomain b step.after
      rw [afterEq]
      exact refine_domain b modulus step.multiplier state.intervals domain
    have nextBound : (nextState state step).intervals.length ≤ b.toNat := by
      change step.after.length ≤ b.toNat
      rw [afterEq]
      exact refine_components_le_width b modulus step.multiplier
        state.intervals domain
    have tailMultipliers : ∀ laterStep ∈ rest,
        laterStep.multiplier ≤ capValue := by
      intro laterStep member
      exact multipliers laterStep (List.mem_cons_of_mem _ member)
    have tail := ih (nextState state step) nextDomain nextBound
      tailMultipliers later
    dsimp only [proposalsAlong, sortComparisonsAlong, List.length_cons]
    constructor
    · calc
        _ ≤ unit + rest.length * unit := Nat.add_le_add headCount tail.1
        _ = (rest.length + 1) * unit := by
          simp [Nat.add_mul, Nat.add_comm]
    · calc
        _ ≤ unit * unit + rest.length * (unit * unit) :=
          Nat.add_le_add headSort tail.2
        _ = (rest.length + 1) * (unit * unit) := by
          simp [Nat.add_mul, Nat.add_comm]

theorem run_work_le (oracle : Int → Bool) (modulus b : Int)
    (state : State) (remaining totalFuel index : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (initialBound : state.intervals.length ≤ b.toNat)
    (previousLe : state.previous.getD 0 ≤ cap modulus b totalFuel index)
    (budgetLe : index + remaining ≤ totalFuel) :
    let unit := b.toNat * ((cap modulus b totalFuel totalFuel).toNat + 1)
    proposalsAlong modulus b state (run oracle modulus b state remaining).steps ≤
      remaining * unit ∧
      sortComparisonsAlong modulus b state
        (run oracle modulus b state remaining).steps ≤
        remaining * (unit * unit) := by
  have capped := run_multipliers_le_cap oracle modulus b state
    remaining totalFuel index positiveB threeB domain previousLe budgetLe
  have execution := (run_spec oracle modulus b state remaining).1
  have work := source_execution_work_le (fun multiplier => oracle multiplier = true)
    modulus b (cap modulus b totalFuel totalFuel) _ state
    (run oracle modulus b state remaining).steps positiveB threeB
    domain.1 initialBound capped.2 execution
  have stepCount := run_steps_le_fuel oracle modulus b state remaining
  let unit := b.toNat * ((cap modulus b totalFuel totalFuel).toNat + 1)
  exact ⟨Nat.le_trans work.1 (Nat.mul_le_mul_right unit stepCount),
    Nat.le_trans work.2 (Nat.mul_le_mul_right (unit * unit) stepCount)⟩

/-- Input-only work bounds for the standard entry route, including its
    one-query initial probe and the branch that records no refinement. -/
theorem entry_work_le (oracle : Int → Bool) (modulus b : Int)
    (fuel : Nat) (positiveB : 0 < b) (threeB : 3 * b ≤ modulus) :
    let unit := b.toNat * ((cap modulus b fuel fuel).toNat + 1)
    proposalsAlong modulus b (initialState b 1)
      (enter oracle modulus b fuel).steps ≤ fuel * unit ∧
      sortComparisonsAlong modulus b (initialState b 1)
        (enter oracle modulus b fuel).steps ≤ fuel * (unit * unit) := by
  cases fuel with
  | zero => simp [enter, proposalsAlong, sortComparisonsAlong]
  | succ budget =>
    by_cases accepted : oracle 1 = true
    · have domain := initial_state_domain b 1 positiveB
      have initialBound : (initialState b 1).intervals.length ≤ b.toNat := by
        simp only [initialState, List.length_cons, List.length_nil]
        omega
      have initialCap : (initialState b 1).previous.getD 0 ≤
          cap modulus b (budget + 1) 0 := by
        simp [initialState, cap]
      have work := run_work_le oracle modulus b (initialState b 1)
        budget (budget + 1) 0 positiveB threeB domain initialBound
        initialCap (by omega)
      rw [enter, ite_eq_left accepted]
      dsimp only [Report.steps]
      let unit := b.toNat *
        ((cap modulus b (budget + 1) (budget + 1)).toNat + 1)
      exact ⟨Nat.le_trans work.1
          (Nat.mul_le_mul_right unit (by omega : budget ≤ budget + 1)),
        Nat.le_trans work.2
          (Nat.mul_le_mul_right (unit * unit)
            (by omega : budget ≤ budget + 1))⟩
    · rw [enter, ite_eq_right accepted]
      simp [proposalsAlong, sortComparisonsAlong]

theorem entry_merge_passes_le (oracle : Int → Bool) (modulus b : Int)
    (fuel : Nat) (positiveB : 0 < b) (threeB : 3 * b ≤ modulus) :
    mergePassesAlong modulus b (initialState b 1)
      (enter oracle modulus b fuel).steps ≤
        fuel * (b.toNat * ((cap modulus b fuel fuel).toNat + 1)) := by
  exact Nat.le_trans (mergePassesAlong_le_proposalsAlong modulus b
    (initialState b 1) (enter oracle modulus b fuel).steps)
    (entry_work_le oracle modulus b fuel positiveB threeB).1

end Cryptopals.PaddingWholeWork47
