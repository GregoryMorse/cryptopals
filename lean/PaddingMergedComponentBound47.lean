import PaddingRunStepBudget47
import Mathlib.Data.Fintype.Card
import Mathlib.Data.List.Nodup
import Mathlib.Data.Int.Interval

set_option autoImplicit false

namespace Cryptopals.PaddingMergedComponentBound47

open PaddingIntervals PaddingOracleHostMerge PaddingSourceController

/-- In the reversed merge accumulator, lower endpoints are strictly descending. -/
def ReverseStrict (intervals : List Interval) : Prop :=
  intervals.Pairwise (fun first second => second.1 < first.1)

theorem mergeStep_reverse_strict (b : Int) (reversed : List Interval)
    (next : Interval) (ordered : ReverseStrict reversed)
    (domain : IntervalDomain b reversed) :
    ReverseStrict (mergeStep reversed next) := by
  cases reversed with
  | nil => simp [mergeStep, ReverseStrict]
  | cons previous done =>
    have parts := List.pairwise_cons.mp ordered
    have previousValid := (domain previous (by simp)).2.1
    by_cases touches : next.1 ≤ previous.2 + 1
    · simp only [mergeStep, touches, ite_true]
      exact List.pairwise_cons.mpr ⟨parts.1, parts.2⟩
    · simp only [mergeStep, touches, ite_false]
      apply List.pairwise_cons.mpr
      constructor
      · intro interval member
        rcases List.mem_cons.mp member with same | tail
        · subst interval
          omega
        · have before := parts.1 interval tail
          omega
      · exact ordered

theorem mergeFold_reverse_strict (b : Int)
    (pending reversed : List Interval)
    (remaining : IntervalDomain b pending)
    (completed : IntervalDomain b reversed)
    (ordered : ReverseStrict reversed) :
    ReverseStrict (pending.foldl mergeStep reversed) := by
  induction pending generalizing reversed with
  | nil => exact ordered
  | cons next rest ih =>
    exact ih (mergeStep reversed next)
      (by intro interval member
          exact remaining interval (List.mem_cons_of_mem _ member))
      (merge_step_domain b reversed next completed (remaining next (by simp)))
      (mergeStep_reverse_strict b reversed next ordered completed)

theorem reverse_strict_lower_nodup (intervals : List Interval)
    (ordered : ReverseStrict intervals) :
    (intervals.map Prod.fst).Nodup := by
  induction intervals with
  | nil => simp
  | cons head tail ih =>
    have parts := List.pairwise_cons.mp ordered
    apply List.nodup_cons.mpr
    constructor
    · intro member
      obtain ⟨interval, inTail, equal⟩ := List.mem_map.mp member
      have before := parts.1 interval inTail
      omega
    · exact ih parts.2

theorem mergeSorted_lower_nodup (b : Int) (intervals : List Interval)
    (domain : IntervalDomain b intervals) :
    ((mergeSorted intervals).map Prod.fst).Nodup := by
  have ordered := mergeFold_reverse_strict b intervals [] domain
    (by intro interval member; cases member) (by simp [ReverseStrict])
  have distinct := reverse_strict_lower_nodup _ ordered
  change (((intervals.foldl mergeStep []).reverse).map Prod.fst).Nodup
  rw [List.map_reverse]
  exact List.nodup_reverse.mpr distinct

theorem interval_domain_count_le_width (b : Int) (intervals : List Interval)
    (domain : IntervalDomain b intervals)
    (distinct : (intervals.map Prod.fst).Nodup) :
    intervals.length ≤ b.toNat := by
  classical
  have contained : (intervals.map Prod.fst).toFinset ⊆
      Finset.Ico (2 * b) (3 * b) := by
    intro lower member
    obtain ⟨interval, inList, rfl⟩ :=
      List.mem_map.mp (List.mem_toFinset.mp member)
    have bounds := domain interval inList
    exact Finset.mem_Ico.mpr ⟨bounds.1, by omega⟩
  have count := Finset.card_le_card contained
  rw [List.toFinset_card_of_nodup distinct, Int.card_Ico] at count
  simpa only [List.length_map, show 3 * b - 2 * b = b by omega] using count

/-- The executable sort-and-merge refinement can store no more components
    than there are integers in the admissible block-width interval. -/
theorem refine_components_le_width (b modulus multiplier : Int)
    (intervals : List Interval) (domain : IntervalDomain b intervals) :
    (PaddingOracleHostMerge.refine intervals multiplier modulus b).length ≤
      b.toNat := by
  have raw := raw_refine_domain b modulus multiplier intervals domain
  have sortedDomain : IntervalDomain b
      (sortIntervals (PaddingOracleHostRefine.rawRefine intervals multiplier modulus b)) := by
    intro interval member
    exact raw interval ((sortIntervals_mem _ _).mp member)
  have distinct := mergeSorted_lower_nodup b _ sortedDomain
  have resultDomain := refine_domain b modulus multiplier intervals domain
  exact interval_domain_count_le_width b _ resultDomain
    (by simpa only [PaddingOracleHostMerge.refine] using distinct)

theorem source_execution_final_components_le_width
    (accepts : Int → Prop) (modulus b : Int)
    (final state : PaddingOracleSourceTrace.State)
    (steps : List PaddingOracleSourceTrace.Step)
    (domain : IntervalDomain b state.intervals)
    (initialBound : state.intervals.length ≤ b.toNat)
    (execution : PaddingOracleSourceTrace.SourceExecution
      accepts modulus b final state steps) :
    final.intervals.length ≤ b.toNat := by
  induction steps generalizing state with
  | nil =>
    change state = final at execution
    subst final
    exact initialBound
  | cons step rest ih =>
    change _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ at execution
    obtain ⟨_, _, _, _, _, afterEq, _, later⟩ := execution
    have nextDomain : IntervalDomain b
        (PaddingOracleSourceTrace.nextState state step).intervals := by
      change IntervalDomain b step.after
      rw [afterEq]
      exact refine_domain b modulus step.multiplier state.intervals domain
    have nextBound :
        (PaddingOracleSourceTrace.nextState state step).intervals.length ≤
          b.toNat := by
      change step.after.length ≤ b.toNat
      rw [afterEq]
      exact refine_components_le_width b modulus step.multiplier
        state.intervals domain
    exact ih (PaddingOracleSourceTrace.nextState state step)
      nextDomain nextBound later

theorem source_execution_steps_components_le_width
    (accepts : Int → Prop) (modulus b : Int)
    (final state : PaddingOracleSourceTrace.State)
    (steps : List PaddingOracleSourceTrace.Step)
    (domain : IntervalDomain b state.intervals)
    (execution : PaddingOracleSourceTrace.SourceExecution
      accepts modulus b final state steps) :
    ∀ step ∈ steps, step.after.length ≤ b.toNat := by
  induction steps generalizing state with
  | nil =>
    intro step member
    cases member
  | cons first rest ih =>
    change _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ at execution
    obtain ⟨_, _, _, _, _, afterEq, _, later⟩ := execution
    have nextDomain : IntervalDomain b
        (PaddingOracleSourceTrace.nextState state first).intervals := by
      change IntervalDomain b first.after
      rw [afterEq]
      exact refine_domain b modulus first.multiplier state.intervals domain
    intro step member
    rcases List.mem_cons.mp member with same | tail
    · subst step
      rw [afterEq]
      exact refine_components_le_width b modulus first.multiplier
        state.intervals domain
    · exact ih (PaddingOracleSourceTrace.nextState state first)
        nextDomain later step tail

/-- Component count remains bounded for the actual executable controller, no
    matter how the Boolean oracle responds or where the run stops. -/
theorem run_final_components_le_width (oracle : Int → Bool)
    (modulus b : Int) (state : PaddingOracleSourceTrace.State)
    (fuel : Nat) (domain : IntervalDomain b state.intervals)
    (initialBound : state.intervals.length ≤ b.toNat) :
    (PaddingSourceController.run oracle modulus b state fuel).state.intervals.length ≤
      b.toNat := by
  have execution := (PaddingSourceController.run_spec oracle modulus b state fuel).1
  exact source_execution_final_components_le_width
    (fun multiplier => oracle multiplier = true) modulus b _ state _
    domain initialBound execution

theorem run_all_steps_components_le_width (oracle : Int → Bool)
    (modulus b : Int) (state : PaddingOracleSourceTrace.State)
    (fuel : Nat) (domain : IntervalDomain b state.intervals) :
    ∀ step ∈ (PaddingSourceController.run oracle modulus b state fuel).steps,
      step.after.length ≤ b.toNat := by
  have execution := (PaddingSourceController.run_spec oracle modulus b state fuel).1
  exact source_execution_steps_components_le_width
    (fun multiplier => oracle multiplier = true) modulus b _ state _
    domain execution

theorem entry_final_components_le_width (oracle : Int → Bool)
    (modulus b : Int) (fuel : Nat) (positiveB : 0 < b) :
    (PaddingSourceController.enter oracle modulus b fuel).state.intervals.length ≤
      b.toNat := by
  have initialBound : (PaddingSourceController.initialState b 1).intervals.length ≤
      b.toNat := by
    simp only [PaddingSourceController.initialState, List.length_cons, List.length_nil]
    omega
  cases fuel with
  | zero =>
    simp only [PaddingSourceController.enter, PaddingSourceController.initialState,
      List.length_cons, List.length_nil]
    omega
  | succ budget =>
    by_cases accepted : oracle 1 = true
    · have domain := (PaddingSourceController.initial_state_domain b 1 positiveB).1
      have bounded := run_final_components_le_width oracle modulus b
        (PaddingSourceController.initialState b 1) budget domain initialBound
      rw [PaddingSourceController.enter, ite_eq_left accepted]
      exact bounded
    · rw [PaddingSourceController.enter, ite_eq_right accepted]
      simp only [PaddingSourceController.initialState, List.length_cons, List.length_nil]
      omega

end Cryptopals.PaddingMergedComponentBound47
