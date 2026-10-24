import LllInitializationDotBounds62
import LllDotWork62

set_option autoImplicit false

/-! Derive every initialization dot operand and prefix bound from the
integer input's dimensions and height. No temporary-size premise or
successful execution trace is supplied. -/
namespace Cryptopals.LllInitializationOperandBounds62

open LllReductionState62 LllGramSchmidtUpdates62 LllStateInitialization62
open LllRawPairBounds62 LllCanonicalArithmetic62 LllDotAccumulatorBounds62 LllDotWork62
open LllMagnitudeBits62 LllNormBounds62 LllRationalDenominators62
open LllSourceArithmeticBounds62 LllInitializationDotBounds62 LllExecutionRationals62
open LllRowBounds62

theorem source_height_covers_input (rows columns height : Nat) : height ≤ sourceBits rows columns height := by
  have cover := (source_bits_cover rows columns height).1
  unfold rowBits coefficientBits normBits at cover
  omega

theorem input_coordinate_height {m n : Nat} (basis : Fin m → Fin n → Int) (height : Nat)
    (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (row : Fin m) (column : Fin n) :
    Height (canonical (rationalize (basis row) column)) (sourceBits m n height) := by
  exact height_mono _ height _ (integer_pair_height _ height (entries row column)) (source_height_covers_input m n height)

theorem orthogonal_coordinate_height {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (row : Fin m) (column : Fin n) :
    Height (canonical ((sourceData basis).orthogonal[row.val]! column)) (sourceBits m n height) := by
  have representation := orthogonal_representation_binary (initialState basis) (initialized_valid basis independent)
    row column (inputBound n height) (normBits n height) (input_bound_one_le n height) (input_bound_binary n height)
    (input_initial_norms basis independent height entries)
  exact canonical_representation_height _ _ _ _ representation
    (source_bits_cover m n height).2.2.2.2.1 (source_bits_cover m n height).2.2.2.1

theorem initial_norm_height {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (row : Fin m) :
    Height (canonical ((initialState basis).norms row)) (sourceBits m n height) := by
  have representation := norm_representation_binary (initialState basis) (initialized_valid basis independent)
    row (inputBound n height) (normBits n height) (input_bound_one_le n height) (input_bound_binary n height)
    (input_initial_norms basis independent height entries)
  exact canonical_representation_height _ _ _ _ representation
    (source_bits_cover m n height).2.2.2.2.1 (source_bits_cover m n height).2.2.1

theorem projection_prefix_height {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (bounded : count ≤ m) (row : Fin m) (column : Fin n) :
    let value := LllProjectionLoop62.projectLoop (rationalize (basis row))
      ((sourceData basis).orthogonal.take count) (rationalize (basis row)) column
    Height (canonical value) (sourceBits m n height) := by
  have representation := input_initialization_table_projection_representation basis independent height entries bounded row column
  have denOrder : normBits n height * count ≤ sourceBits m n height :=
    le_trans (Nat.mul_le_mul_left _ bounded) (source_bits_cover m n height).2.2.2.2.1
  have numOrder : normBits n height + 1 + normBits n height * count ≤ sourceBits m n height :=
    le_trans (Nat.add_le_add_left (Nat.mul_le_mul_left _ bounded) _) (source_bits_cover m n height).2.2.2.1
  exact canonical_representation_height _ _ _ _ representation denOrder numOrder

theorem initialization_dot_work {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (inputRow orthogonalRow : Fin m) :
    work (List.ofFn (rationalize (basis inputRow))) (List.ofFn ((sourceData basis).orthogonal[orthogonalRow.val]!)) 0 ≤
      n * stepBudget (sourceBits m n height) + 1 := by
  exact vector_work_bound _ _ _ (input_coordinate_height basis height entries inputRow)
    (orthogonal_coordinate_height basis independent height entries orthogonalRow)
    (fun _ bounded => initialization_dot_pair_height basis independent height entries bounded inputRow orthogonalRow)

theorem initialization_norm_dot_work {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (row : Fin m) :
    let values := (sourceData basis).orthogonal[row.val]!
    work (List.ofFn values) (List.ofFn values) 0 ≤ n * stepBudget (sourceBits m n height) + 1 := by
  exact vector_work_bound _ _ _ (orthogonal_coordinate_height basis independent height entries row)
    (orthogonal_coordinate_height basis independent height entries row)
    (fun _ bounded => initialization_norm_dot_pair_height basis independent height entries bounded row)

theorem initialization_dot_raw_operands {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (bounded : count < n)
    (inputRow orthogonalRow : Fin m) :
    let left := rationalize (basis inputRow) ⟨count, bounded⟩
    let right := (sourceData basis).orthogonal[orthogonalRow.val]! ⟨count, bounded⟩
    let accumulator := partialDot (rationalize (basis inputRow)) ((sourceData basis).orthogonal[orthogonalRow.val]!) (Nat.le_of_lt bounded)
    Height (LllRationalPair62.mul (canonical left) (canonical right)) (2 * sourceBits m n height) ∧
      Height (LllRationalPair62.add (canonical accumulator) (canonical (left * right))) (3 * sourceBits m n height + 1) ∧
      stepWork left right accumulator ≤ stepBudget (sourceBits m n height) := by
  have left := input_coordinate_height basis height entries inputRow ⟨count, bounded⟩
  have right := orthogonal_coordinate_height basis independent height entries orthogonalRow ⟨count, bounded⟩
  have prior := initialization_dot_pair_height basis independent height entries (Nat.le_of_lt bounded) inputRow orthogonalRow
  exact ⟨product_raw_height _ _ _ left right, sum_raw_height _ _ _ _ left right prior,
    step_work_bound _ _ _ _ left right prior⟩

end Cryptopals.LllInitializationOperandBounds62
