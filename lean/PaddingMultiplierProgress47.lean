import PaddingCandidateDescent47

set_option autoImplicit false

namespace Cryptopals.PaddingMultiplierProgress47

open PaddingIntervals PaddingOracleSourceTrace PaddingSourceController
open PaddingSourceSingle PaddingSingleWindowWork47 PaddingFirstStepWork47

/-- A successful single-interval search starts beyond the previous
    multiplier whenever the interval has not collapsed to one integer. -/
theorem single_search_hit_gt_previous (oracle : Int → Bool)
    (interval : Interval) (modulus b previous hit : Int) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (positivePrevious : 0 < previous)
    (inside : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b)
    (nonSingleton : interval.1 < interval.2)
    (found : (search oracle interval modulus b
      (ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus) fuel).answer =
        some hit) :
    previous < hit := by
  have positiveModulus : 0 < modulus := by omega
  have upperPositive : 0 < interval.2 := by omega
  have productLower := Int.mul_le_mul_of_nonneg_left
    (show 1 ≤ previous by omega) (show 0 ≤ interval.2 by omega)
  simp only [mul_one] at productLower
  have productGt : 2 * b < interval.2 * previous := by omega
  let first := ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus
  have startBound : 2 * (interval.2 * previous - 2 * b) ≤
      first * modulus :=
    (ceiling_division _ _ first positiveModulus).mp (le_refl first)
  have firstNonnegative := initial_quotient_nonnegative interval previous
    modulus b positiveModulus positiveB positivePrevious inside
  have window := search_found_window_budget oracle interval modulus b first
    hit fuel positiveB positiveModulus firstNonnegative inside found
  let quotient := first +
    ((search oracle interval modulus b first fuel).windows : Int) - 1
  have quotientLe := window.1
  change first ≤ quotient at quotientLe
  have quotientProduct := Int.mul_le_mul_of_nonneg_right quotientLe
    (by omega : 0 ≤ modulus)
  have numeratorGt : previous * interval.2 <
      2 * b + quotient * modulus := by
    rw [mul_comm previous interval.2]
    omega
  have lowerHit := (search_found_window_bounds oracle interval modulus b
    first hit fuel found).1
  change ceilDiv (2 * b + quotient * modulus) interval.2 ≤ hit at lowerHit
  by_contra notGreater
  have ceilingLe : ceilDiv (2 * b + quotient * modulus) interval.2 ≤
      previous := by omega
  have numeratorLe := (ceiling_division _ interval.2 previous
    upperPositive).mp ceilingLe
  omega

/-- The executable controller never selects a successful multiplier at or
    below the previous one while its current interval list is unresolved. -/
theorem choose_hit_gt_previous (oracle : Int → Bool)
    (modulus b : Int) (state : State) (previous hit : Int) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (previousEq : state.previous = some previous)
    (unresolved : readout state.intervals = none)
    (found : (choose oracle modulus b state fuel).answer = some hit) :
    previous < hit := by
  have positivePrevious := domain.2 previous previousEq
  cases intervals : state.intervals with
  | nil =>
    simp only [choose, previousEq, intervals, List.length_nil,
      Nat.not_lt_zero, ite_false] at found
    cases found
  | cons interval rest =>
    cases rest with
    | nil =>
      have inside := domain.1 interval (by simp [intervals])
      have nonSingleton : interval.1 < interval.2 := by
        have unequal : interval.1 ≠ interval.2 := by
          intro same
          have read : readout state.intervals = some interval.1 := by
            rw [intervals]
            cases interval with
            | mk lower upper => simp only at same ⊢; simp [readout, same]
          rw [read] at unresolved
          cases unresolved
        omega
      have singleFound :
          (search oracle interval modulus b
            (ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus)
            fuel).answer = some hit := by
        simpa only [choose, previousEq, intervals] using found
      exact single_search_hit_gt_previous oracle interval modulus b previous
        hit fuel positiveB threeB positivePrevious inside nonSingleton
        singleFound
    | cons second tail =>
      have linearFound :
          (linear oracle (previous + 1) fuel).answer = some hit := by
        simpa only [choose, previousEq, intervals,
          List.length_cons, ite_eq_left (by omega : 1 < tail.length + 1 + 1)]
          using found
      have bounds := linear_hit_within_fuel oracle (previous + 1) fuel hit
        linearFound
      omega

/-- Consecutive recorded successful multipliers strictly increase, starting
    above any previous multiplier supplied with the initial state. -/
def StrictStepMultipliers (previous : Option Int) : List Step → Prop
  | [] => True
  | step :: rest =>
      (∀ value, previous = some value → value < step.multiplier) ∧
        StrictStepMultipliers (some step.multiplier) rest

theorem run_strict_multipliers (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state) :
    StrictStepMultipliers state.previous
      (run oracle modulus b state fuel).steps := by
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value =>
      rw [run.eq_def, read]
      trivial
    | none =>
      cases fuel with
      | zero =>
        rw [run.eq_def, read]
        trivial
      | succ budget =>
        cases observed : (choose oracle modulus b state (budget + 1)).answer with
        | none =>
          rw [run.eq_def, read]
          dsimp only
          rw [observed]
          trivial
        | some hit =>
          have positiveModulus : 0 < modulus := by omega
          have positive := choice_positive oracle modulus b state
            (budget + 1) hit positiveB positiveModulus domain observed
          have selected := choose_spec oracle modulus b state (budget + 1)
          have detail := selected.2.2.2 hit observed
          have increases : ∀ previous, state.previous = some previous →
              previous < hit := by
            intro previous previousEq
            exact choose_hit_gt_previous oracle modulus b state previous hit
              (budget + 1) positiveB threeB domain previousEq read observed
          have nextDomain := selected_step_domain modulus b state
            (choose oracle modulus b state (budget + 1)) hit domain positive
          have later := ih
            (budget + 1 - (choose oracle modulus b state (budget + 1)).calls)
            (by omega)
            (nextState state (selectedStep modulus b state
              (choose oracle modulus b state (budget + 1)) hit)) nextDomain
          rw [run.eq_def, read]
          dsimp only
          rw [observed]
          dsimp only
          rw [dite_eq_left positive, dite_eq_left detail.2.2]
          change (∀ value, state.previous = some value →
              value < (selectedStep modulus b state
                (choose oracle modulus b state (budget + 1)) hit).multiplier) ∧
            StrictStepMultipliers
              (some (selectedStep modulus b state
                (choose oracle modulus b state (budget + 1)) hit).multiplier)
              (run oracle modulus b
                (nextState state (selectedStep modulus b state
                  (choose oracle modulus b state (budget + 1)) hit))
                (budget + 1 - (choose oracle modulus b state (budget + 1)).calls)).steps
          simpa only [selectedStep, nextState] using And.intro increases later

theorem strict_trace_all_gt_previous (previous : Int) (steps : List Step)
    (strict : StrictStepMultipliers (some previous) steps) :
    ∀ step ∈ steps, previous < step.multiplier := by
  induction steps generalizing previous with
  | nil =>
    intro step member
    cases member
  | cons first rest ih =>
    change (∀ value, some previous = some value →
        value < first.multiplier) ∧
      StrictStepMultipliers (some first.multiplier) rest at strict
    have firstGreater := strict.1 previous rfl
    intro step member
    rcases List.mem_cons.mp member with same | tail
    · subst step
      exact firstGreater
    · exact lt_trans firstGreater
        (ih first.multiplier strict.2 step tail)

theorem strict_trace_multiplier_nodup (previous : Option Int)
    (steps : List Step) (strict : StrictStepMultipliers previous steps) :
    (steps.map Step.multiplier).Nodup := by
  induction steps generalizing previous with
  | nil => simp
  | cons first rest ih =>
    change (∀ value, previous = some value →
        value < first.multiplier) ∧
      StrictStepMultipliers (some first.multiplier) rest at strict
    apply List.nodup_cons.mpr
    constructor
    · intro member
      obtain ⟨step, inRest, equal⟩ := List.mem_map.mp member
      have greater := strict_trace_all_gt_previous first.multiplier rest
        strict.2 step inRest
      omega
    · exact ih (some first.multiplier) strict.2

theorem run_multiplier_nodup (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state) :
    ((run oracle modulus b state fuel).steps.map Step.multiplier).Nodup :=
  strict_trace_multiplier_nodup state.previous _
    (run_strict_multipliers oracle modulus b state fuel
      positiveB threeB domain)

end Cryptopals.PaddingMultiplierProgress47
