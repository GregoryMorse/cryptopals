import ConcreteLll62RationalBounds
import LllInitializationDotBounds62

set_option autoImplicit false

/-! The actual published matrix instantiates the scalar operand/work and
initialization accumulator bounds. All work units refer to the explicit
elementary bit model, not measured Python/C# runtime or a complete LLL cost. -/
namespace Cryptopals.ConcreteLll62ArithmeticWork

open LllReductionState62 LllRawPairBounds62 LllSourceArithmeticBounds62 LllPartialReduction62
open LllExecutionBounds62 LllStateInitialization62 LllScalarWork62 LllNormalizationWork62
open LllRoundingBounds62 LllInitializationDotBounds62 LllProjectionLoop62
open ConcreteLll62ReductionState ConcreteLll62Termination

theorem arithmetic_exponents : sourceBits 22 22 133 = 13704 ∧
    2 * sourceBits 22 22 133 + 1 = 27409 ∧
    2 * (2 * sourceBits 22 22 133 + 1) + 3 = 54821 := by
  norm_num [sourceBits, LllMagnitudeBits62.normBits, LllMagnitudeBits62.rowBits,
    LllMagnitudeBits62.coefficientBits]

theorem frontier_scalar_heights (state : State 22 22) (row : Fin 22)
    (reached : Reached initial 1 state row.val) (steps : Nat) (stepBound : steps ≤ row.val)
    (i j column : Fin 22) (before : j < i) :
    Height (canonical ((takeReductions state row row.val le_rfl steps).mu i j)) 13704 ∧
      Height (canonical ((takeReductions state row row.val le_rfl steps).norms i)) 13704 ∧
      Height (canonical ((takeReductions state row row.val le_rfl steps).orthogonal i column)) 13704 := by
  have coefficients := frontier_coefficient_pair_height basis published_independent 133 input_entry_height
    state row reached steps stepBound i j before
  have norms := frontier_norm_pair_height basis published_independent 133 input_entry_height state row reached steps i
  have orthogonal := frontier_orthogonal_pair_height basis published_independent 133 input_entry_height state row reached steps i column
  rw [arithmetic_exponents.1] at coefficients norms orthogonal
  exact ⟨coefficients, norms, orthogonal⟩

theorem primitive_costs (first second : LllRationalPair62.Pair)
    (firstBound : Height first 13704) (secondBound : Height second 13704) (secondValid : second.denominator ≠ 0) :
    addCost first second ≤ scalarBudget 27409 ∧ subCost first second ≤ scalarBudget 27409 ∧
      pythonSubCost first second ≤ scalarBudget 27409 ∧ mulCost first second ≤ scalarBudget 27409 ∧
      divCost first second ≤ scalarBudget 27409 ∧ comparisonCost first second ≤ scalarBudget 27409 := by
  have a : Height first (sourceBits 22 22 133) := by rw [arithmetic_exponents.1]; exact firstBound
  have b : Height second (sourceBits 22 22 133) := by rw [arithmetic_exponents.1]; exact secondBound
  have bounded := source_scalar_costs first second 22 22 133 a b secondValid
  rw [arithmetic_exponents.2.1] at bounded
  exact bounded

theorem raw_add_normalization_steps (first second : LllRationalPair62.Pair)
    (firstBound : Height first 13704) (secondBound : Height second 13704) :
    EuclideanWorkBound.steps (LllRationalPair62.add first second).numerator.natAbs
      (LllRationalPair62.add first second).denominator.natAbs ≤ 54821 := by
  have bounded : Height (LllRationalPair62.add first second) 27409 := add_height first second 13704 13704 firstBound secondBound
  exact normalization_gcd_steps _ 27409 bounded

theorem initialization_accumulator_representations (count : Nat) (countBound : count ≤ 22)
    (inputRow orthogonalRow : Fin 22) :
    let dot := dotAccumulator ((List.ofFn (rationalize (basis inputRow))).take count)
      ((List.ofFn ((sourceData basis).orthogonal[orthogonalRow.val]!)).take count) 0
    let values := (sourceData basis).orthogonal[orthogonalRow.val]!
    let squared := dotAccumulator ((List.ofFn values).take count) ((List.ofFn values).take count) 0
    (dot.den : Int) ≤ (2 : Int) ^ 6358 ∧ |dot.num| ≤ (2 : Int) ^ 6803 ∧
      (squared.den : Int) ≤ (2 : Int) ^ 12716 ∧ |squared.num| ≤ (2 : Int) ^ 13318 := by
  have dot := initialization_dot_representation basis published_independent 133 input_entry_height countBound inputRow orthogonalRow
  have squared := initialization_norm_dot_representation basis published_independent 133 input_entry_height countBound orthogonalRow
  have dotNum : 22 + 133 + (LllMagnitudeBits62.normBits 22 133 + 1) + LllMagnitudeBits62.normBits 22 133 * 22 = 6803 := by
    norm_num [LllMagnitudeBits62.normBits]
  have dotDen : LllMagnitudeBits62.normBits 22 133 * 22 = 6358 := by norm_num [LllMagnitudeBits62.normBits]
  have normNum : 22 + (LllMagnitudeBits62.normBits 22 133 + 1) + (LllMagnitudeBits62.normBits 22 133 + 1) +
      (LllMagnitudeBits62.normBits 22 133 * 22 + LllMagnitudeBits62.normBits 22 133 * 22) = 13318 := by
    norm_num [LllMagnitudeBits62.normBits]
  have normDen : LllMagnitudeBits62.normBits 22 133 * 22 + LllMagnitudeBits62.normBits 22 133 * 22 = 12716 := by
    norm_num [LllMagnitudeBits62.normBits]
  dsimp only at dot squared
  rw [dotNum, dotDen] at dot
  rw [normNum, normDen] at squared
  exact ⟨dot.1, dot.2, squared.1, squared.2⟩

theorem rounding_work (pair : LllRationalPair62.Pair) (bounded : Height pair 13704) (positive : 0 < pair.denominator) :
    roundingCost pair ≤ scalarBudget 27409 ∧ |LllNearestInteger62.round pair| ≤ (2 : Int) ^ 13705 := by
  have source : Height pair (sourceBits 22 22 133) := by rw [arithmetic_exponents.1]; exact bounded
  have work := source_rounding_cost pair 22 22 133 source positive
  rw [arithmetic_exponents.2.1] at work
  exact ⟨work, round_height pair 13704 bounded positive⟩

end Cryptopals.ConcreteLll62ArithmeticWork
