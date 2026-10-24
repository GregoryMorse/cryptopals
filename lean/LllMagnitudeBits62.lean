import LllIntermediateBounds62

set_option autoImplicit false

/-! Explicit polynomial binary exponents for integer rows and selected
multipliers. Bounds on rational values are separate from bounds on their
reduced numerators and denominators, which are not asserted here. -/
namespace Cryptopals.LllMagnitudeBits62

open LllReductionState62 LllNormBounds62 LllNormIdentities62 LllRowBounds62
open LllWeightGrowth62 LllPartialReduction62 LllIntermediateBounds62

def normBits (columns height : Nat) : Nat := columns + 2 * height + 1
def coefficientBits (rows normExponent : Nat) : Nat := normExponent * rows + rows + normExponent + 1
def rowBits (rows normExponent : Nat) : Nat :=
  rows + normExponent + 2 * (rows + coefficientBits rows normExponent) + 1
def multiplierBits (rows normExponent : Nat) : Nat := rows + coefficientBits rows normExponent + 1

theorem integer_product_binary (left right : Int) (leftExponent rightExponent : Nat)
    (leftBound : |left| ≤ (2 : Int) ^ leftExponent) (rightBound : |right| ≤ (2 : Int) ^ rightExponent) :
    |left * right| ≤ (2 : Int) ^ (leftExponent + rightExponent) := by
  rw [abs_mul, pow_add]
  exact mul_le_mul leftBound rightBound (abs_nonneg _) (by positivity)

theorem integer_reduce_coordinate_binary (entry previous multiple : Int) (rowExponent multiplierExponent : Nat)
    (entryBound : |entry| ≤ (2 : Int) ^ rowExponent) (previousBound : |previous| ≤ (2 : Int) ^ rowExponent)
    (multipleBound : |multiple| ≤ (2 : Int) ^ multiplierExponent) :
    |entry - multiple * previous| ≤ (2 : Int) ^ (rowExponent + multiplierExponent + 1) := by
  have product := integer_product_binary previous multiple rowExponent multiplierExponent previousBound multipleBound
  rw [mul_comm previous multiple] at product
  have oldLe : (2 : Int) ^ rowExponent ≤ 2 ^ (rowExponent + multiplierExponent) :=
    pow_le_pow_right₀ (by norm_num) (by omega)
  have sumBound := le_trans (abs_sub entry (multiple * previous)) (add_le_add entryBound product)
  rw [pow_succ]
  linarith

theorem input_bound_binary (columns height : Nat) :
    inputBound columns height ≤ (2 : Rat) ^ normBits columns height := by
  have dimension : (columns : Rat) ≤ (2 : Rat) ^ columns := by exact_mod_cast (Nat.le_of_lt columns.lt_two_pow_self)
  have powerOne : (1 : Rat) ≤ 2 ^ (columns + 2 * height) := one_le_pow₀ (by norm_num)
  calc
    _ ≤ (2 : Rat) ^ columns * 2 ^ (2 * height) + 1 :=
      add_le_add (mul_le_mul_of_nonneg_right dimension (by positivity)) le_rfl
    _ = (2 : Rat) ^ (columns + 2 * height) + 1 := by rw [pow_add]
    _ ≤ (2 : Rat) ^ normBits columns height := by unfold normBits; rw [pow_succ]; linarith

theorem coefficient_bound_binary (rows exponent : Nat) (bound : Rat)
    (oneLe : 1 ≤ bound) (bounded : bound ≤ (2 : Rat) ^ exponent) :
    coefficientBound rows bound ≤ (2 : Rat) ^ coefficientBits rows exponent := by
  have nonnegative : 0 ≤ bound := le_trans (by norm_num) oneLe
  have dimension : (rows : Rat) ≤ (2 : Rat) ^ rows := by exact_mod_cast (Nat.le_of_lt rows.lt_two_pow_self)
  have powerBound := pow_le_pow_left₀ nonnegative bounded rows
  have rowBound := mul_le_mul dimension bounded nonnegative (by positivity : (0 : Rat) ≤ 2 ^ rows)
  have productBound := mul_le_mul powerBound rowBound (by positivity : (0 : Rat) ≤ (rows : Rat) * bound)
    (by positivity : (0 : Rat) ≤ (2 ^ exponent) ^ rows)
  have productEq : ((2 : Rat) ^ exponent) ^ rows * (2 ^ rows * 2 ^ exponent) =
      (2 : Rat) ^ (exponent * rows + rows + exponent) := by
    simp only [← pow_mul, ← pow_add]
    congr 1
    omega
  rw [productEq] at productBound
  have powerOne : (1 : Rat) ≤ 2 ^ (exponent * rows + rows + exponent) := one_le_pow₀ (by norm_num)
  unfold coefficientBound coefficientBits
  rw [pow_succ]
  linarith

theorem row_magnitude_binary (rows exponent : Nat) (bound : Rat)
    (oneLe : 1 ≤ bound) (bounded : bound ≤ (2 : Rat) ^ exponent) :
    rowMagnitude rows bound ≤ (2 : Rat) ^ rowBits rows exponent := by
  have nonnegative : 0 ≤ bound := le_trans (by norm_num) oneLe
  have coefficientOne := coefficient_bound_one_le rows bound oneLe
  have coefficientNonnegative : 0 ≤ coefficientBound rows bound := le_trans (by norm_num) coefficientOne
  have dimension : (rows : Rat) ≤ (2 : Rat) ^ rows := by exact_mod_cast (Nat.le_of_lt rows.lt_two_pow_self)
  have rowBound : (rows : Rat) * bound ≤ (2 : Rat) ^ (rows + exponent) := by
    rw [pow_add]
    exact mul_le_mul dimension bounded nonnegative (by positivity)
  have weightBound : (2 : Rat) ^ rows * coefficientBound rows bound ≤
      (2 : Rat) ^ (rows + coefficientBits rows exponent) := by
    rw [pow_add]
    exact mul_le_mul_of_nonneg_left (coefficient_bound_binary rows exponent bound oneLe bounded) (by positivity)
  have squared := pow_le_pow_left₀ (show (0 : Rat) ≤ 2 ^ rows * coefficientBound rows bound by positivity) weightBound 2
  have productBound := mul_le_mul rowBound squared (sq_nonneg _) (by positivity)
  have productEq : (2 : Rat) ^ (rows + exponent) *
      ((2 : Rat) ^ (rows + coefficientBits rows exponent)) ^ 2 =
      (2 : Rat) ^ (rows + exponent + 2 * (rows + coefficientBits rows exponent)) := by
    rw [← pow_mul, ← pow_add]
    congr 1
    ring
  rw [productEq] at productBound
  have powerOne : (1 : Rat) ≤ 2 ^ (rows + exponent + 2 * (rows + coefficientBits rows exponent)) :=
    one_le_pow₀ (by norm_num)
  unfold rowMagnitude rowBits
  rw [pow_succ (2 : Rat) (rows + exponent + 2 * (rows + coefficientBits rows exponent))]
  linarith

theorem multiplier_magnitude_binary (rows exponent : Nat) (bound : Rat)
    (oneLe : 1 ≤ bound) (bounded : bound ≤ (2 : Rat) ^ exponent) :
    multiplierMagnitude rows bound ≤ (2 : Rat) ^ multiplierBits rows exponent := by
  have scaled := mul_le_mul_of_nonneg_left (coefficient_bound_binary rows exponent bound oneLe bounded)
    (by positivity : (0 : Rat) ≤ 2 ^ rows)
  rw [← pow_add] at scaled
  have powerOne : (1 : Rat) ≤ 2 ^ (rows + coefficientBits rows exponent) := one_le_pow₀ (by norm_num)
  unfold multiplierMagnitude multiplierBits
  rw [pow_succ]
  linarith

theorem intermediate_coordinate_binary {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (steps : Nat) (stepBound : steps ≤ row.val)
    (bound : Rat) (exponent : Nat) (oneLe : 1 ≤ bound) (bounded : bound ≤ (2 : Rat) ^ exponent)
    (norms : NormBound state bound) (rows : RowBound state ((m : Rat) * bound))
    (earlier : EarlierReduced state row) (i : Fin m) (column : Fin n) :
    |(takeReductions state row row.val le_rfl steps).basis i column| ≤ (2 : Int) ^ rowBits m exponent := by
  have value := le_trans (take_uniform_coordinate_bound state valid row steps stepBound bound oneLe norms rows earlier i column)
    (row_magnitude_binary m exponent bound oneLe bounded)
  exact_mod_cast value

theorem intermediate_multiplier_binary {m n : Nat} (state : State m n) (valid : Valid state)
    (row previous : Fin m) (before : previous < row) (steps : Nat) (stepBound : steps ≤ row.val)
    (bound : Rat) (exponent : Nat) (oneLe : 1 ≤ bound) (bounded : bound ≤ (2 : Rat) ^ exponent)
    (norms : NormBound state bound) (rows : RowBound state ((m : Rat) * bound))
    (earlier : EarlierReduced state row) :
    |LllSizeReduction62.nearest ((takeReductions state row row.val le_rfl steps).mu row previous)| ≤
      (2 : Int) ^ multiplierBits m exponent := by
  have value := le_trans (take_uniform_multiplier_bound state valid row previous before steps stepBound bound oneLe norms rows earlier)
    (multiplier_magnitude_binary m exponent bound oneLe bounded)
  exact_mod_cast value

theorem intermediate_coefficient_value_binary {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (steps : Nat) (stepBound : steps ≤ row.val)
    (bound : Rat) (exponent : Nat) (oneLe : 1 ≤ bound) (bounded : bound ≤ (2 : Rat) ^ exponent)
    (norms : NormBound state bound) (rows : RowBound state ((m : Rat) * bound))
    (earlier : EarlierReduced state row) (i j : Fin m) (before : j < i) :
    |(takeReductions state row row.val le_rfl steps).mu i j| ≤
      (2 : Rat) ^ (m + coefficientBits m exponent) := by
  have value := take_uniform_coefficients state valid row steps stepBound bound oneLe norms rows earlier i j before
  have scaled := mul_le_mul_of_nonneg_left (coefficient_bound_binary m exponent bound oneLe bounded)
    (by positivity : (0 : Rat) ≤ 2 ^ m)
  rw [← pow_add] at scaled
  exact le_trans value scaled

theorem orthogonal_value_binary {m n : Nat} (state : State m n) (valid : Valid state)
    (bound : Rat) (exponent : Nat) (oneLe : 1 ≤ bound) (bounded : bound ≤ (2 : Rat) ^ exponent)
    (norms : NormBound state bound) (row : Fin m) :
    1 / (2 : Rat) ^ (exponent * m) ≤ state.norms row ∧ state.norms row ≤ (2 : Rat) ^ exponent := by
  constructor
  · apply (div_le_iff₀ (by positivity : (0 : Rat) < 2 ^ (exponent * m))).mpr
    have lower := reciprocal_norm_bound state valid bound oneLe norms row
    have nonnegative : 0 ≤ bound := le_trans (by norm_num) oneLe
    have upper := pow_le_pow_left₀ nonnegative bounded m
    rw [← pow_mul] at upper
    have scaled := mul_le_mul_of_nonneg_right upper (le_of_lt (valid.positive row))
    nlinarith
  · exact le_trans (norms row) bounded

end Cryptopals.LllMagnitudeBits62
