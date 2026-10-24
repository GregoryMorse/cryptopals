import LllOuterWork62

set_option autoImplicit false

/-! Fresh checking starts from the computed final basis, whose input
height is derived from its proved row norms, not supplied as a premise. -/
namespace Cryptopals.LllFinalBasisHeight62

open LllReductionState62 LllGramSchmidtUpdates62 LllNormIdentities62 LllNormBounds62
open LllCompleteReduction62 LllExecutionBounds62 LllMagnitudeBits62 LllRowBounds62
open LllRawPairBounds62 LllSourceArithmeticBounds62 LllReachedExpressionBounds62
open LllExecutionRationals62 LllInitializationOperandBounds62 LllStateInitialization62

def finalHeight (rows columns height : Nat) : Nat := rows + normBits columns height + 1

theorem scaled_input_binary (rows columns height : Nat) :
    (rows : Rat) * inputBound columns height + 1 ≤ (2 : Rat) ^ finalHeight rows columns height := by
  have dimension : (rows : Rat) ≤ (2 : Rat) ^ rows := by exact_mod_cast (Nat.le_of_lt rows.lt_two_pow_self)
  have product := mul_le_mul dimension (input_bound_binary columns height)
    (by have := input_bound_one_le columns height; linarith) (by positivity : (0 : Rat) ≤ 2 ^ rows)
  rw [← pow_add] at product
  have powerOne : (1 : Rat) ≤ 2 ^ (rows + normBits columns height) := one_le_pow₀ (by norm_num)
  unfold finalHeight
  rw [pow_succ]
  linarith

theorem final_entries_height {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (row : Fin m) (column : Fin n) :
    |(reduceIndependent basis independent).state.basis row column| ≤ (2 : Int) ^ finalHeight m n height := by
  have rows := (reduction_norm_and_row_bounds basis independent height entries).2
  have coordinate := coordinate_abs_bound (rationalize ((reduceIndependent basis independent).state.basis row))
    ((m : Rat) * inputBound n height) (rows row) column
  have result := le_trans coordinate (scaled_input_binary m n height)
  dsimp only [rationalize] at result
  exact_mod_cast result

theorem initial_fields {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    FieldsBound (initialState basis) (sourceBits m n height) := by
  refine ⟨?_, initial_norm_height basis independent height entries⟩
  intro i j before
  have representation := input_reached_coefficient_representation basis independent height entries
    (initialState basis) 1 Reached.initial i j before
  apply canonical_representation_height _ _ _ _ representation (source_bits_cover m n height).2.2.2.2.1
  have cover := (source_bits_cover m n height).2.1
  omega

theorem final_height_linear (rows columns height : Nat) :
    finalHeight rows columns height ≤ 2 * (rows + columns + height + 1) := by
  unfold finalHeight normBits
  omega

end Cryptopals.LllFinalBasisHeight62
