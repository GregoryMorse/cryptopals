import LllDotAccumulatorBounds62
import LllSourceArithmeticBounds62

set_option autoImplicit false

/-! Apply the common-denominator accumulator bound to the two literal
Gram--Schmidt dot loops: integer input against an orthogonal row, and
the orthogonal row against itself. All coordinate prefixes are covered. -/
namespace Cryptopals.LllInitializationDotBounds62

open LllGramSchmidtUpdates62 LllReductionState62 LllNormBounds62 LllRowBounds62
open LllMagnitudeBits62 LllStateInitialization62 LllRationalDenominators62 LllGramFractions62
open LllDotAccumulatorBounds62 LllSourceArithmeticBounds62 RationalCommonDenominator
open LllRawPairBounds62 LllProjectionLoop62

theorem orthogonal_coordinate_value_binary {m n : Nat} (state : State m n) (valid : Valid state)
    (bound : Rat) (exponent : Nat) (oneLe : 1 ≤ bound) (bounded : bound ≤ (2 : Rat) ^ exponent)
    (norms : NormBound state bound) (row : Fin m) (column : Fin n) :
    |state.orthogonal row column| ≤ (2 : Rat) ^ (exponent + 1) := by
  have rowBound : norm (state.orthogonal row) ≤ bound := by rw [← valid.norm_eq]; exact norms row
  have coordinate := LllNormIdentities62.coordinate_abs_bound _ bound rowBound column
  have powerOne : (1 : Rat) ≤ 2 ^ exponent := one_le_pow₀ (by norm_num)
  rw [pow_succ]
  linarith

theorem initialization_dot_representation {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (countBound : count ≤ n) (inputRow orthogonalRow : Fin m) :
    let a := normBits n height
    let value := dotAccumulator ((List.ofFn (rationalize (basis inputRow))).take count)
      ((List.ofFn ((sourceData basis).orthogonal[orthogonalRow.val]!)).take count) 0
    (value.den : Int) ≤ (2 : Int) ^ (a * m) ∧
      |value.num| ≤ (2 : Int) ^ (n + height + (a + 1) + a * m) := by
  let state := initialState basis
  have valid : Valid state := initialized_valid basis independent
  have norms : NormBound state (inputBound n height) := input_initial_norms basis independent height entries
  have determinant : beforeDet state orthogonalRow ≤ (2 : Int) ^ (normBits n height * m) := by
    apply le_trans (prefix_determinant_binary state valid (Nat.le_of_lt orthogonalRow.isLt) _ _
      (input_bound_one_le n height) (input_bound_binary n height) norms)
    exact pow_le_pow_right₀ (by norm_num) (Nat.mul_le_mul_left _ (Nat.le_of_lt orthogonalRow.isLt))
  have leftValues : ∀ column, |rationalize (basis inputRow) column| ≤ (2 : Rat) ^ height := by
    intro column
    change |(basis inputRow column : Rat)| ≤ _
    exact_mod_cast entries inputRow column
  have rightValues := orthogonal_coordinate_value_binary state valid _ _ (input_bound_one_le n height)
    (input_bound_binary n height) norms orthogonalRow
  have result := partial_dot_representation (rationalize (basis inputRow)) (state.orthogonal orthogonalRow) countBound
    1 (beforeDet state orthogonalRow) (by norm_num) (before_det_positive state valid orthogonalRow)
    (fun column => integer_has_denominator (basis inputRow column) 1)
    (orthogonal_has_denominator state valid orthogonalRow)
    0 (normBits n height * m) height (normBits n height + 1) (by norm_num) determinant leftValues rightValues
  simpa only [partialDot, state, initialState, Nat.zero_add] using result

theorem initialization_norm_dot_representation {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (countBound : count ≤ n) (row : Fin m) :
    let a := normBits n height
    let values := (sourceData basis).orthogonal[row.val]!
    let value := dotAccumulator ((List.ofFn values).take count) ((List.ofFn values).take count) 0
    (value.den : Int) ≤ (2 : Int) ^ (a * m + a * m) ∧
      |value.num| ≤ (2 : Int) ^ (n + (a + 1) + (a + 1) + (a * m + a * m)) := by
  let state := initialState basis
  have valid : Valid state := initialized_valid basis independent
  have norms : NormBound state (inputBound n height) := input_initial_norms basis independent height entries
  have determinant : beforeDet state row ≤ (2 : Int) ^ (normBits n height * m) := by
    apply le_trans (prefix_determinant_binary state valid (Nat.le_of_lt row.isLt) _ _
      (input_bound_one_le n height) (input_bound_binary n height) norms)
    exact pow_le_pow_right₀ (by norm_num) (Nat.mul_le_mul_left _ (Nat.le_of_lt row.isLt))
  have values := orthogonal_coordinate_value_binary state valid _ _ (input_bound_one_le n height)
    (input_bound_binary n height) norms row
  have result := partial_dot_representation (state.orthogonal row) (state.orthogonal row) countBound
    (beforeDet state row) (beforeDet state row) (before_det_positive state valid row) (before_det_positive state valid row)
    (orthogonal_has_denominator state valid row) (orthogonal_has_denominator state valid row)
    (normBits n height * m) (normBits n height * m) (normBits n height + 1) (normBits n height + 1)
    determinant determinant values values
  simpa only [partialDot, state, initialState] using result

theorem initialization_dot_bits_cover (rows columns height : Nat) :
    normBits columns height * rows + normBits columns height * rows ≤ sourceBits rows columns height ∧
      columns + height + (normBits columns height + 1) + normBits columns height * rows ≤ sourceBits rows columns height ∧
      columns + (normBits columns height + 1) + (normBits columns height + 1) +
        (normBits columns height * rows + normBits columns height * rows) ≤ sourceBits rows columns height := by
  have cover := (source_bits_cover rows columns height).1
  have expansion : rowBits rows (normBits columns height) =
      2 * (normBits columns height * rows) + 5 * rows + 3 * normBits columns height + 3 := by
    unfold rowBits coefficientBits
    ring
  rw [expansion] at cover
  unfold normBits at *
  omega

theorem initialization_dot_pair_height {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (countBound : count ≤ n) (inputRow orthogonalRow : Fin m) :
    let value := dotAccumulator ((List.ofFn (rationalize (basis inputRow))).take count)
      ((List.ofFn ((sourceData basis).orthogonal[orthogonalRow.val]!)).take count) 0
    Height (canonical value) (sourceBits m n height) := by
  exact canonical_representation_height _ _ _ _
    (initialization_dot_representation basis independent height entries countBound inputRow orthogonalRow)
    (source_bits_cover m n height).2.2.2.2.1 (initialization_dot_bits_cover m n height).2.1

theorem initialization_norm_dot_pair_height {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (countBound : count ≤ n) (row : Fin m) :
    let values := (sourceData basis).orthogonal[row.val]!
    let value := dotAccumulator ((List.ofFn values).take count) ((List.ofFn values).take count) 0
    Height (canonical value) (sourceBits m n height) := by
  exact canonical_representation_height _ _ _ _
    (initialization_norm_dot_representation basis independent height entries countBound row)
    (initialization_dot_bits_cover m n height).1 (initialization_dot_bits_cover m n height).2.2

end Cryptopals.LllInitializationDotBounds62
