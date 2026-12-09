import PaddingSymbolicNextSelector47

set_option autoImplicit false

namespace Cryptopals.PaddingSymbolicNextState47

open PaddingOracleSourceTrace PaddingSourceController
open PaddingSymbolicNextGeometry47 PaddingSymbolicNextSelector47
open PaddingLinearSelectorFamily47

def advance (b j : Int) (state : State) (fuel : Nat) : State :=
  nextState state (selectedStep (256 * b) b state
    (choose (honestOracle b) (256 * b) b state fuel)
    (nextMultiplier j))

theorem symbolic_advance (b j : Int) (state : State) (fuel : Nat)
    (positiveJ : 1 ≤ j) (nextSmall : nextMultiplier j < b)
    (enough : 2 ≤ fuel)
    (previous : state.previous = some (currentMultiplier j))
    (intervals : state.intervals =
      [(2 * b, 2 * b + currentWidth b j)]) :
    (advance b j state fuel).previous = some (nextMultiplier j) ∧
    (advance b j state fuel).intervals =
      [(2 * b, 2 * b + currentWidth b (nextIndex j))] ∧
    (advance b j state fuel).queries = state.queries +
      (choose (honestOracle b) (256 * b) b state fuel).calls ∧
    1 ≤ (choose (honestOracle b) (256 * b) b state fuel).calls ∧
    (choose (honestOracle b) (256 * b) b state fuel).calls ≤ 2 := by
  have selected := symbolic_next_choice b j state fuel positiveJ nextSmall
    enough previous intervals
  exact ⟨rfl, by simpa only [advance, nextState, selectedStep] using
    selected.2.2.2.1, rfl, selected.2.1, selected.2.2.1⟩

theorem symbolic_run_unroll (b j : Int) (state : State) (fuel : Nat)
    (positiveJ : 1 ≤ j) (nextSmall : nextMultiplier j < b)
    (enough : 2 ≤ fuel)
    (previous : state.previous = some (currentMultiplier j))
    (intervals : state.intervals =
      [(2 * b, 2 * b + currentWidth b j)]) :
    let selection := choose (honestOracle b) (256 * b) b state fuel
    let step := selectedStep (256 * b) b state selection (nextMultiplier j)
    let later := run (honestOracle b) (256 * b) b
      (nextState state step) (fuel - selection.calls)
    run (honestOracle b) (256 * b) b state fuel =
      {later with
        steps := step :: later.steps
        calls := selection.calls + later.calls
        windows := selection.windows + later.windows } := by
  have selected := next_choose b j state fuel positiveJ nextSmall enough
    previous intervals
  have widthPositive := (width_division_bounds b j positiveJ nextSmall).1
  have unread : readout state.intervals = none := by
    rw [intervals]
    simp only [readout]
    split_ifs with equal
    · omega
    · rfl
  have hitPositive := next_multiplier_positive j positiveJ
  have callPositive : 0 <
      (choose (honestOracle b) (256 * b) b state fuel).calls := by
    omega
  cases fuel with
  | zero => omega
  | succ budget =>
      rw [run.eq_def, unread]
      dsimp only
      rw [selected.1]
      dsimp only
      rw [dite_eq_left hitPositive, dite_eq_left callPositive]

end Cryptopals.PaddingSymbolicNextState47
