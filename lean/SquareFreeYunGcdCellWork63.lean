import SquareFreeGcdCallWork63
import GF128WordGCDCellWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeYunGcdCellWork63

open GF128WordPolynomial GF128WordSquareFree GF128WordGCDCellWork63
open SquareFreeGcdCallWork63

/-- Conservative Euclidean division-cell charge for a monic GCD whose two
    coefficient lists each have length at most `width`. Final monic scaling
    is a separate primitive charge. -/
def gcdCellCap (width : Nat) : Nat :=
  width * (width * (width * width + 2 * width + 1))

theorem gcd_cells_le_cap (left right : List GF128Bit.Word)
    (width : Nat) (leftBound : left.length ≤ width)
    (rightBound : right.length ≤ width) :
    (gcdWordsWithCells left right).2 ≤ gcdCellCap width := by
  have base := gcd_words_with_cells_le left right
  have both : max left.length right.length ≤ width :=
    max_le leftBound rightBound
  exact base.trans (by unfold gcdCellCap; gcongr)

theorem remaining_length_le_measure (state : YunSource63.State) :
    state.algebra.remaining.length ≤ YunSource63.measure state := by
  unfold YunSource63.measure yunMeasure
  rw [state.remainingCanonical, state.repeatedCanonical]
  omega

theorem repeated_length_le_measure (state : YunSource63.State) :
    state.algebra.repeated.length ≤ YunSource63.measure state := by
  unfold YunSource63.measure yunMeasure
  rw [state.remainingCanonical, state.repeatedCanonical]
  omega

/-- Two cached monic GCD evaluations occur per active Yun round: the shared
    step and the emitted-layer test. Charge only their Euclidean division
    cells here. -/
def loopWithGcdCells (state : YunSource63.State) :
    YunSource63.Result × Nat := by
  if unit : state.algebra.remaining = [1] then
    exact (⟨[], state, 0⟩, 0)
  else
    let tail := loopWithGcdCells (YunSource63.step state)
    let cells := (gcdWordsWithCells state.algebra.remaining
      state.algebra.repeated).2
    exact (⟨YunSource63.emitted state ++ tail.1.entries,
      tail.1.finalState, tail.1.rounds + 1⟩, 2 * cells + tail.2)
  termination_by YunSource63.measure state
  decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_with_gcd_cells_result (state : YunSource63.State) :
    (loopWithGcdCells state).1 = YunSource63.loop state := by
  rw [loopWithGcdCells, YunSource63.loop]
  split
  · rfl
  · rename_i active
    have later := loop_with_gcd_cells_result (YunSource63.step state)
    dsimp only []
    rw [later]
termination_by YunSource63.measure state
decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_with_gcd_cells_le (state : YunSource63.State)
    (width : Nat) (bounded : YunSource63.measure state ≤ width) :
    (loopWithGcdCells state).2 ≤
      gcdCellCap width * (loopWithGcdCalls state).2 := by
  rw [loopWithGcdCells, loopWithGcdCalls]
  split
  · simp
  · rename_i active
    have stepBound : YunSource63.measure (YunSource63.step state) ≤ width :=
      (Nat.le_of_lt (YunSource63.step_measure_strict state active)).trans bounded
    have later := loop_with_gcd_cells_le (YunSource63.step state)
      width stepBound
    have current := gcd_cells_le_cap state.algebra.remaining
      state.algebra.repeated width
      ((remaining_length_le_measure state).trans bounded)
      ((repeated_length_le_measure state).trans bounded)
    dsimp only []
    calc
      2 * (gcdWordsWithCells state.algebra.remaining
          state.algebra.repeated).2 +
          (loopWithGcdCells (YunSource63.step state)).2 ≤
        2 * gcdCellCap width +
          gcdCellCap width * (loopWithGcdCalls (YunSource63.step state)).2 :=
            Nat.add_le_add (Nat.mul_le_mul_left 2 current) later
      _ = gcdCellCap width *
          ((loopWithGcdCalls (YunSource63.step state)).2 + 2) := by ring
termination_by YunSource63.measure state
decreasing_by exact YunSource63.step_measure_strict state (by assumption)

end Cryptopals.SquareFreeYunGcdCellWork63
