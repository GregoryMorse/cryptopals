import PaddingSymbolicTrace47

set_option autoImplicit false

namespace Cryptopals.PaddingSymbolicRunPrefix47

open PaddingOracleSourceTrace PaddingSourceController
open PaddingLinearSelectorFamily47 PaddingSymbolicNextGeometry47
open PaddingSymbolicNextState47
open PaddingSymbolicTrace47
open PaddingSecondHit47

def indexFrom (j : Int) : Nat → Int
  | 0 => j
  | k + 1 => indexFrom (nextIndex j) k

theorem index_from_step (j : Int) (k : Nat) :
    indexFrom (nextIndex j) k = nextIndex (indexFrom j k) := by
  induction k generalizing j with
  | zero => rfl
  | succ k ih =>
      change indexFrom (nextIndex (nextIndex j)) k =
        nextIndex (indexFrom (nextIndex j) k)
      exact ih (nextIndex j)

theorem index_from_one (k : Nat) : indexFrom 1 k = indexAt k := by
  induction k with
  | zero => rfl
  | succ k ih =>
      change indexFrom (nextIndex 1) k = nextIndex (indexAt k)
      rw [index_from_step, ih]

/-- The report obtained by peeling off a fixed number of actual controller
    steps and leaving the remaining recursive `run` intact. -/
def reportPrefix (b j : Int) (state : State) (fuel : Nat) : Nat → Report
  | 0 => run (honestOracle b) (256 * b) b state fuel
  | k + 1 =>
      let selection := choose (honestOracle b) (256 * b) b state fuel
      let step := selectedStep (256 * b) b state selection
        (nextMultiplier j)
      let later := reportPrefix b (nextIndex j) (nextState state step)
        (fuel - selection.calls) k
      {later with
        steps := step :: later.steps
        calls := selection.calls + later.calls
        windows := selection.windows + later.windows}

theorem run_eq_report_prefix (b j : Int) (state : State) (fuel k : Nat)
    (positiveJ : 1 ≤ j)
    (previous : state.previous = some (currentMultiplier j))
    (intervals : state.intervals =
      [(2 * b, 2 * b + currentWidth b j)])
    (enough : 2 * k ≤ fuel)
    (guarded : ∀ i < k, nextMultiplier (indexFrom j i) < b) :
    run (honestOracle b) (256 * b) b state fuel =
      reportPrefix b j state fuel k := by
  induction k generalizing j state fuel with
  | zero => rfl
  | succ k ih =>
      have nextSmall : nextMultiplier j < b := guarded 0 (by omega)
      have enoughNow : 2 ≤ fuel := by omega
      let selection := choose (honestOracle b) (256 * b) b state fuel
      let step := selectedStep (256 * b) b state selection
        (nextMultiplier j)
      have advanced := symbolic_advance b j state fuel positiveJ nextSmall
        enoughNow previous intervals
      have previousNext : (nextState state step).previous =
          some (currentMultiplier (nextIndex j)) := advanced.1
      have intervalsNext : (nextState state step).intervals =
          [(2 * b, 2 * b + currentWidth b (nextIndex j))] :=
        advanced.2.1
      have fuelNext : 2 * k ≤ fuel - selection.calls := by
        have callsAtMost : selection.calls ≤ 2 := advanced.2.2.2.2
        omega
      have guardsNext : ∀ i < k,
          nextMultiplier (indexFrom (nextIndex j) i) < b := by
        intro i below
        have later := guarded (i + 1) (by omega)
        simpa only [indexFrom] using later
      have positiveNext : 1 ≤ nextIndex j := by
        dsimp [nextIndex]
        omega
      have tail := ih (nextIndex j) (nextState state step)
        (fuel - selection.calls) positiveNext previousNext intervalsNext
        fuelNext guardsNext
      have unroll := symbolic_run_unroll b j state fuel positiveJ
        nextSmall enoughNow previous intervals
      rw [unroll]
      change
        (let later := run (honestOracle b) (256 * b) b
          (nextState state step) (fuel - selection.calls)
        {later with
          steps := step :: later.steps
          calls := selection.calls + later.calls
          windows := selection.windows + later.windows}) =
        (let later := reportPrefix b (nextIndex j) (nextState state step)
          (fuel - selection.calls) k
        {later with
          steps := step :: later.steps
          calls := selection.calls + later.calls
          windows := selection.windows + later.windows})
      rw [tail]

theorem reached_run_eq_report_prefix (b : Int) (state : State)
    (fuel k : Nat)
    (previous : state.previous = some (currentMultiplier 1))
    (intervals : state.intervals =
      [(2 * b, 2 * b + currentWidth b 1)])
    (enough : 2 * k ≤ fuel)
    (currentSmall : currentMultiplier (indexAt k) < b) :
    run (honestOracle b) (256 * b) b state fuel =
      reportPrefix b 1 state fuel k := by
  apply run_eq_report_prefix b 1 state fuel k (by omega)
    previous intervals enough
  intro i before
  rw [index_from_one]
  exact guarded_of_current_small b k currentSmall i before

theorem first_run_unroll (b : Int) (initial : State) (fuel : Nat)
    (largeB : 387 < b) (enough : 46 ≤ fuel)
    (initialPrevious : initial.previous = none)
    (initialIntervals : initial.intervals = [(2 * b, 3 * b - 1)]) :
    let selection := choose (honestOracle b) (256 * b) b initial fuel
    let step := selectedStep (256 * b) b initial selection 129
    let later := run (honestOracle b) (256 * b) b
      (afterFirstChoice b initial fuel) (fuel - selection.calls)
    run (honestOracle b) (256 * b) b initial fuel =
      {later with
        steps := step :: later.steps
        calls := selection.calls + later.calls
        windows := selection.windows + later.windows} := by
  have first := first_two_selected_choices b initial fuel largeB enough
    initialPrevious initialIntervals
  have unread : readout initial.intervals = none := by
    rw [initialIntervals]
    simp only [readout]
    split_ifs with equal
    · omega
    · rfl
  have callPositive : 0 <
      (choose (honestOracle b) (256 * b) b initial fuel).calls := by
    rw [first.2.1]
    omega
  cases fuel with
  | zero => omega
  | succ budget =>
      rw [run.eq_def, unread]
      dsimp only
      rw [first.1]
      dsimp only
      rw [dite_eq_left (show 0 < (129 : Int) by omega),
        dite_eq_left callPositive]
      rfl

theorem initial_run_eq_report_prefix (b : Int) (initial : State)
    (fuel k : Nat) (largeB : 387 < b)
    (firstEnough : 46 ≤ fuel) (enough : 44 + 2 * k ≤ fuel)
    (initialPrevious : initial.previous = none)
    (initialIntervals : initial.intervals = [(2 * b, 3 * b - 1)])
    (currentSmall : currentMultiplier (indexAt k) < b) :
    let selection := choose (honestOracle b) (256 * b) b initial fuel
    let step := selectedStep (256 * b) b initial selection 129
    let later := reportPrefix b 1 (afterFirstChoice b initial fuel)
      (fuel - selection.calls) k
    run (honestOracle b) (256 * b) b initial fuel =
      {later with
        steps := step :: later.steps
        calls := selection.calls + later.calls
        windows := selection.windows + later.windows} := by
  have first := first_two_selected_choices b initial fuel largeB firstEnough
    initialPrevious initialIntervals
  have anchoredPrevious : (afterFirstChoice b initial fuel).previous =
      some (currentMultiplier 1) := by
    norm_num [afterFirstChoice, nextState, selectedStep,
      currentMultiplier]
  have anchoredIntervals : (afterFirstChoice b initial fuel).intervals =
      [(2 * b, 2 * b + currentWidth b 1)] := by
    simpa [currentWidth, currentMultiplier, firstWidth] using first.2.2.1
  have remaining : 2 * k ≤ fuel - 44 := by omega
  have tail := reached_run_eq_report_prefix b (afterFirstChoice b initial fuel)
    (fuel - 44) k anchoredPrevious anchoredIntervals remaining currentSmall
  have unroll := first_run_unroll b initial fuel largeB firstEnough
    initialPrevious initialIntervals
  rw [unroll]
  dsimp only
  rw [first.2.1]
  rw [tail]

end Cryptopals.PaddingSymbolicRunPrefix47
