import LllScalarWork62
import LllExecutionRationals62

set_option autoImplicit false

/-! The proved all-execution rational representations supply concrete raw
pair bounds to manual scalar arithmetic. The bound depends only on input
dimensions and height, not a supplied temporary-size assumption. -/
namespace Cryptopals.LllSourceArithmeticBounds62

open LllGramSchmidtUpdates62 LllReductionState62 LllMagnitudeBits62 LllExecutionBounds62
open LllExecutionRationals62 LllPartialReduction62 LllStateInitialization62
open LllRawPairBounds62 LllScalarWork62 LllNormalizationWork62 LllRoundingBounds62

def sourceBits (rows columns height : Nat) : Nat :=
  let a := normBits columns height
  max (rowBits rows a) (rows + coefficientBits rows a + a * rows + a + 1) + 8

theorem source_bits_cover (rows columns height : Nat) :
    rowBits rows (normBits columns height) ≤ sourceBits rows columns height ∧
      rows + coefficientBits rows (normBits columns height) + normBits columns height * rows ≤ sourceBits rows columns height ∧
      normBits columns height + normBits columns height * rows ≤ sourceBits rows columns height ∧
      normBits columns height + 1 + normBits columns height * rows ≤ sourceBits rows columns height ∧
      normBits columns height * rows ≤ sourceBits rows columns height ∧ 7 ≤ sourceBits rows columns height := by
  dsimp only [sourceBits]
  have left := Nat.le_max_left (rowBits rows (normBits columns height))
    (rows + coefficientBits rows (normBits columns height) + normBits columns height * rows + normBits columns height + 1)
  have right := Nat.le_max_right (rowBits rows (normBits columns height))
    (rows + coefficientBits rows (normBits columns height) + normBits columns height * rows + normBits columns height + 1)
  omega

theorem canonical_representation_height (value : Rat) (denBits numBits bits : Nat)
    (representation : (value.den : Int) ≤ (2 : Int) ^ denBits ∧ |value.num| ≤ (2 : Int) ^ numBits)
    (denOrder : denBits ≤ bits) (numOrder : numBits ≤ bits) : Height (canonical value) bits := by
  exact canonical_height value bits
    (le_trans representation.2 (pow_le_pow_right₀ (by norm_num) numOrder))
    (le_trans representation.1 (pow_le_pow_right₀ (by norm_num) denOrder))

theorem canonical_denominator_positive (value : Rat) : 0 < (canonical value).denominator := by
  change (0 : Int) < (value.den : Int)
  exact_mod_cast value.den_pos

theorem frontier_coefficient_pair_height {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (stepBound : steps ≤ row.val) (i j : Fin m) (before : j < i) :
    Height (canonical ((takeReductions state row row.val le_rfl steps).mu i j)) (sourceBits m n height) := by
  exact canonical_representation_height _ _ _ _
    (input_frontier_coefficient_representation basis independent height entries state row reached steps stepBound i j before)
    (source_bits_cover m n height).2.2.2.2.1 (source_bits_cover m n height).2.1

theorem frontier_norm_pair_height {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (i : Fin m) :
    Height (canonical ((takeReductions state row row.val le_rfl steps).norms i)) (sourceBits m n height) := by
  exact canonical_representation_height _ _ _ _
    (input_frontier_norm_representation basis independent height entries state row reached steps i)
    (source_bits_cover m n height).2.2.2.2.1 (source_bits_cover m n height).2.2.1

theorem frontier_orthogonal_pair_height {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (i : Fin m) (column : Fin n) :
    Height (canonical ((takeReductions state row row.val le_rfl steps).orthogonal i column)) (sourceBits m n height) := by
  exact canonical_representation_height _ _ _ _
    (input_frontier_orthogonal_representation basis independent height entries state row reached steps i column)
    (source_bits_cover m n height).2.2.2.2.1 (source_bits_cover m n height).2.2.2.1

theorem frontier_integer_pair_height {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (stepBound : steps ≤ row.val) (i : Fin m) (column : Fin n) :
    Height ⟨(takeReductions state row row.val le_rfl steps).basis i column, 1⟩ (sourceBits m n height) := by
  apply integer_height
  exact le_trans (input_frontier_coordinates basis independent height entries state row reached steps stepBound i column)
    (pow_le_pow_right₀ (by norm_num) (source_bits_cover m n height).1)

theorem default_constants_height (rows columns height : Nat) :
    Height ⟨99, 100⟩ (sourceBits rows columns height) ∧ Height ⟨1, 2⟩ (sourceBits rows columns height) ∧
      Height ⟨0, 1⟩ (sourceBits rows columns height) ∧ Height ⟨1, 1⟩ (sourceBits rows columns height) ∧
      Height ⟨2, 1⟩ (sourceBits rows columns height) := by
  have order := (source_bits_cover rows columns height).2.2.2.2.2
  have first : Height ⟨99, 100⟩ 7 := by constructor <;> norm_num
  have second : Height ⟨1, 2⟩ 7 := by constructor <;> norm_num
  have third : Height ⟨0, 1⟩ 7 := by constructor <;> norm_num
  have fourth : Height ⟨1, 1⟩ 7 := by constructor <;> norm_num
  have fifth : Height ⟨2, 1⟩ 7 := by constructor <;> norm_num
  exact ⟨height_mono _ _ _ first order, height_mono _ _ _ second order,
    height_mono _ _ _ third order, height_mono _ _ _ fourth order, height_mono _ _ _ fifth order⟩

theorem source_scalar_costs (first second : LllRationalPair62.Pair) (rows columns height : Nat)
    (firstBound : Height first (sourceBits rows columns height))
    (secondBound : Height second (sourceBits rows columns height)) (secondValid : second.denominator ≠ 0) :
    let budget := scalarBudget (2 * sourceBits rows columns height + 1)
    addCost first second ≤ budget ∧ subCost first second ≤ budget ∧ pythonSubCost first second ≤ budget ∧
      mulCost first second ≤ budget ∧ divCost first second ≤ budget ∧ comparisonCost first second ≤ budget := by
  let bits := sourceBits rows columns height
  have order : operationBudget (bits + bits) ≤ operationBudget (2 * bits + 1) := operation_budget_mono _ _ (by omega)
  have high : operationBudget (bits + bits + 1) = operationBudget (2 * bits + 1) := by congr 1; omega
  have scaled : operationBudget (2 * bits + 1) ≤ scalarBudget (2 * bits + 1) := by unfold scalarBudget; omega
  have addition := add_cost_bound first second bits bits firstBound secondBound
  have subtraction := sub_cost_bound first second bits bits firstBound secondBound
  have python := python_sub_cost_bound first second bits bits secondValid firstBound secondBound
  have multiplication := mul_cost_bound first second bits bits firstBound secondBound
  have division := div_cost_bound first second bits bits firstBound secondBound
  have comparison := comparison_cost_bound first second bits bits firstBound secondBound
  rw [high] at addition subtraction
  have same : bits + bits + 1 = 2 * bits + 1 := by omega
  rw [same] at python
  exact ⟨le_trans addition scaled, le_trans subtraction scaled, python,
    le_trans (le_trans multiplication order) scaled, le_trans (le_trans division order) scaled,
    le_trans (le_trans comparison order) scaled⟩

theorem source_rounding_cost (pair : LllRationalPair62.Pair) (rows columns height : Nat)
    (bounded : Height pair (sourceBits rows columns height)) (positive : 0 < pair.denominator) :
    roundingCost pair ≤ scalarBudget (2 * sourceBits rows columns height + 1) := by
  have cost := rounding_cost_bound pair _ bounded positive
  apply le_trans cost
  unfold scalarBudget
  exact Nat.mul_le_mul_left 4 (operation_budget_mono _ _ (by omega))

end Cryptopals.LllSourceArithmeticBounds62
