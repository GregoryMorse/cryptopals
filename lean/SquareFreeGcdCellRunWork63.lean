import SquareFreeYunGcdCellWork63
import GF128WordSquareFreePrimitiveWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeGcdCellRunWork63

open GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open GF128WordTraceLength63 GF128WordGCDCellWork63
open SquareFreeSource63 SquareFreeGcdCallWork63
open SquareFreeYunGcdCellWork63
open GF128WordSquareFreePrimitiveWork63

theorem derivative_length_le_input (value : List GF128Bit.Word) :
    (derivativeWords value).length ≤ value.length := by
  unfold derivativeWords
  exact (trimWords_length_le (rawDerivative value)).trans
    (raw_derivative_length_le value)

theorem input_width_eq_degree (input : Input) :
    input.value.length = (denote input.value).natDegree + 1 := by
  have width := canonical_length_eq_degree_add_one
    input.value input.nonempty
  simpa only [input.canonical] using width

/-- Euclidean GCD division-cell charge for the source-shaped square-free
    route. The initial GCD uses the input and its derivative; each active
    Yun round charges the two cached monic GCD evaluations. -/
def runGcdCells (input : Input) : Nat :=
  let initial := YunSource63.initial input.value input.nonempty input.monic
  let first := (gcdWordsWithCells input.value (derivativeWords input.value)).2
  let rounds := (loopWithGcdCells initial).2
  if SquareFreeSource63.remaining input = [1] then first + rounds
  else first + rounds + runGcdCells (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem run_gcd_cells_le_calls (input : Input) (width : Nat)
    (bounded : (denote input.value).natDegree + 2 ≤ width) :
    runGcdCells input ≤ gcdCellCap width * runGcdCalls input := by
  let initial := YunSource63.initial input.value input.nonempty input.monic
  have inputWidth := input_width_eq_degree input
  have leftBound : input.value.length ≤ width := by omega
  have rightBound : (derivativeWords input.value).length ≤ width :=
    (derivative_length_le_input input.value).trans leftBound
  have first := gcd_cells_le_cap input.value
    (derivativeWords input.value) width leftBound rightBound
  have initialMeasure := YunSource63.initial_measure
    input.value input.nonempty input.monic
  have rounds := loop_with_gcd_cells_le initial width (by
    dsimp [initial]
    rw [initialMeasure]
    exact bounded)
  rw [runGcdCells, runGcdCalls]
  split
  · calc
      (gcdWordsWithCells input.value (derivativeWords input.value)).2 +
          (loopWithGcdCells initial).2 ≤
        gcdCellCap width + gcdCellCap width *
          (loopWithGcdCalls initial).2 := Nat.add_le_add first rounds
      _ = gcdCellCap width *
          (1 + (loopWithGcdCalls initial).2) := by ring
  · rename_i nonunit
    have nextBound : (denote (rootInput input).value).natDegree + 2 ≤
        width := by
      have smaller := root_degree_strict input nonunit
      omega
    have next := run_gcd_cells_le_calls (rootInput input) width nextBound
    calc
      (gcdWordsWithCells input.value (derivativeWords input.value)).2 +
          (loopWithGcdCells initial).2 + runGcdCells (rootInput input) ≤
        gcdCellCap width + gcdCellCap width *
          (loopWithGcdCalls initial).2 +
            gcdCellCap width * runGcdCalls (rootInput input) :=
              Nat.add_le_add (Nat.add_le_add first rounds) next
      _ = gcdCellCap width *
          (1 + (loopWithGcdCalls initial).2 +
            runGcdCalls (rootInput input)) := by ring
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

theorem run_gcd_cells_le_degree (input : Input) :
    runGcdCells input ≤
      gcdCellCap ((denote input.value).natDegree + 2) *
        (5 * (denote input.value).natDegree + 1) := by
  have cells := run_gcd_cells_le_calls input
    ((denote input.value).natDegree + 2) le_rfl
  have calls := run_gcd_calls_le_degree input
  exact cells.trans (Nat.mul_le_mul_left _ calls)

end Cryptopals.SquareFreeGcdCellRunWork63
