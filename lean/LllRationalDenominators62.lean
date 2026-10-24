import LllGramFractions62
import RationalCommonDenominator
import LllNormBounds62

set_option autoImplicit false

/-! Actual normalized denominator/numerator bounds from integer Gram
determinants. These cover stored entries and source prefix residuals;
they do not yet constitute a cost theorem for every raw rational operation. -/
namespace Cryptopals.LllRationalDenominators62

open LllGramSchmidtUpdates62 LllReductionState62 LllPrefixSpan62 LllOrthogonalResidual62
open LllAdjugateProjection62 LllGramDeterminant62 LllGramFractions62
open RationalCommonDenominator LllNormBounds62 LllNormIdentities62
open scoped BigOperators Matrix

theorem residual_has_denominator {m n count : Nat} (state : State m n) (valid : Valid state)
    (bound : count ≤ m) (original : Fin n → Int) (column : Fin n) :
    HasDenominator (orthogonalResidual state count (rationalize original) column)
      (gram state.basis count bound).det := by
  refine ⟨projectionNumerator state.basis bound original column, ?_⟩
  have coordinate := congrFun (scaled_residual_integer state valid bound original) column
  simpa only [Pi.smul_apply, smul_eq_mul, rationalize, mul_comm] using coordinate

theorem orthogonal_has_denominator {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (column : Fin n) : HasDenominator (state.orthogonal row column) (beforeDet state row) := by
  exact ⟨_, orthogonal_coordinate_scaled_integer state valid row column⟩

theorem norm_has_denominator {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    HasDenominator (state.norms row) (beforeDet state row) := by
  exact ⟨_, norm_scaled_integer state valid row⟩

theorem coefficient_has_denominator {m n : Nat} (state : State m n) (valid : Valid state)
    (row column : Fin m) (before : column < row) : HasDenominator (state.mu row column) (throughDet state column) := by
  exact ⟨_, coefficient_scaled_integer state valid row column before⟩

theorem residual_denominator_dvd {m n count : Nat} (state : State m n) (valid : Valid state)
    (bound : count ≤ m) (original : Fin n → Int) (column : Fin n) :
    ((orthogonalResidual state count (rationalize original) column).den : Int) ∣ (gram state.basis count bound).det := by
  exact denominator_dvd _ _ (residual_has_denominator state valid bound original column)

theorem orthogonal_denominator_dvd {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (column : Fin n) : ((state.orthogonal row column).den : Int) ∣ beforeDet state row := by
  exact denominator_dvd _ _ (orthogonal_has_denominator state valid row column)

theorem norm_denominator_dvd {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    ((state.norms row).den : Int) ∣ beforeDet state row := by
  exact denominator_dvd _ _ (norm_has_denominator state valid row)

theorem coefficient_denominator_dvd {m n : Nat} (state : State m n) (valid : Valid state)
    (row column : Fin m) (before : column < row) : ((state.mu row column).den : Int) ∣ throughDet state column := by
  exact denominator_dvd _ _ (coefficient_has_denominator state valid row column before)

theorem prefix_determinant_upper {m n count : Nat} (state : State m n) (valid : Valid state)
    (countBound : count ≤ m) (bound : Rat) (norms : NormBound state bound) :
    ((gram state.basis count countBound).det : Rat) ≤ bound ^ count := by
  rw [determinant_eq_norm_product state valid countBound]
  calc
    _ ≤ ∏ _i : Fin count, bound := by
      apply Finset.prod_le_prod₀
      · intro i _; exact le_of_lt (valid.positive _)
      · intro i _; exact norms _
    _ = _ := by simp

theorem prefix_determinant_binary {m n count : Nat} (state : State m n) (valid : Valid state)
    (countBound : count ≤ m) (bound : Rat) (exponent : Nat) (oneLe : 1 ≤ bound)
    (bounded : bound ≤ (2 : Rat) ^ exponent) (norms : NormBound state bound) :
    (gram state.basis count countBound).det ≤ (2 : Int) ^ (exponent * count) := by
  have nonnegative : 0 ≤ bound := le_trans (by norm_num) oneLe
  have powered := pow_le_pow_left₀ nonnegative bounded count
  rw [← pow_mul] at powered
  exact_mod_cast le_trans (prefix_determinant_upper state valid countBound bound norms) powered

theorem residual_norm_le {m n : Nat} (state : State m n) (valid : Valid state)
    (count : Nat) (original : Vector n) :
    norm (orthogonalResidual state count original) ≤ norm original := by
  let projected := orthogonalResidual state count original
  have difference := residual_difference_span state valid count original
  have dotZero : projected ⬝ᵥ (original - projected) = 0 :=
    dot_zero_on_prefix_span projected (fun i => rationalize (state.basis i)) count
      (residual_dot_basis state valid count original) _ difference
  have reverse : original ⬝ᵥ projected = projected ⬝ᵥ original := dotProduct_comm _ _
  have nonnegative := norm_nonnegative (original - projected)
  rw [dotProduct_sub] at dotZero
  simp only [norm, sub_dotProduct, dotProduct_sub] at nonnegative
  change projected ⬝ᵥ projected ≤ original ⬝ᵥ original
  linarith

theorem residual_representation_binary {m n count : Nat} (state : State m n) (valid : Valid state)
    (countBound : count ≤ m) (original : Fin n → Int) (column : Fin n)
    (bound : Rat) (exponent valueExponent : Nat) (oneLe : 1 ≤ bound)
    (bounded : bound ≤ (2 : Rat) ^ exponent) (norms : NormBound state bound)
    (valueBound : |orthogonalResidual state count (rationalize original) column| ≤ (2 : Rat) ^ valueExponent) :
    ((orthogonalResidual state count (rationalize original) column).den : Int) ≤ (2 : Int) ^ (exponent * count) ∧
      |(orthogonalResidual state count (rationalize original) column).num| ≤ (2 : Int) ^ (valueExponent + exponent * count) := by
  exact binary_representation_bound _ _ (determinant_positive state valid countBound)
    (residual_has_denominator state valid countBound original column) _ _
    (prefix_determinant_binary state valid countBound bound exponent oneLe bounded norms) valueBound

theorem orthogonal_representation_binary {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (column : Fin n) (bound : Rat) (exponent : Nat) (oneLe : 1 ≤ bound)
    (bounded : bound ≤ (2 : Rat) ^ exponent) (norms : NormBound state bound) :
    ((state.orthogonal row column).den : Int) ≤ (2 : Int) ^ (exponent * m) ∧
      |(state.orthogonal row column).num| ≤ (2 : Int) ^ (exponent + 1 + exponent * m) := by
  have denBound : beforeDet state row ≤ (2 : Int) ^ (exponent * m) := by
    apply le_trans (prefix_determinant_binary state valid (Nat.le_of_lt row.isLt) bound exponent oneLe bounded norms)
    exact pow_le_pow_right₀ (by norm_num) (Nat.mul_le_mul_left exponent (Nat.le_of_lt row.isLt))
  have normBound : norm (state.orthogonal row) ≤ bound := by rw [← valid.norm_eq]; exact norms row
  have coordinateBound := coordinate_abs_bound _ bound normBound column
  have valueBound : |state.orthogonal row column| ≤ (2 : Rat) ^ (exponent + 1) := by
    have powerOne : (1 : Rat) ≤ 2 ^ exponent := one_le_pow₀ (by norm_num)
    rw [pow_succ]
    linarith
  exact binary_representation_bound _ _ (before_det_positive state valid row)
    (orthogonal_has_denominator state valid row column) _ _ denBound valueBound

theorem norm_representation_binary {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (bound : Rat) (exponent : Nat) (oneLe : 1 ≤ bound)
    (bounded : bound ≤ (2 : Rat) ^ exponent) (norms : NormBound state bound) :
    ((state.norms row).den : Int) ≤ (2 : Int) ^ (exponent * m) ∧
      |(state.norms row).num| ≤ (2 : Int) ^ (exponent + exponent * m) := by
  have denBound : beforeDet state row ≤ (2 : Int) ^ (exponent * m) := by
    apply le_trans (prefix_determinant_binary state valid (Nat.le_of_lt row.isLt) bound exponent oneLe bounded norms)
    exact pow_le_pow_right₀ (by norm_num) (Nat.mul_le_mul_left exponent (Nat.le_of_lt row.isLt))
  have valueBound : |state.norms row| ≤ (2 : Rat) ^ exponent := by
    rw [abs_of_pos (valid.positive row)]
    exact le_trans (norms row) bounded
  exact binary_representation_bound _ _ (before_det_positive state valid row)
    (norm_has_denominator state valid row) _ _ denBound valueBound

theorem coefficient_representation_binary {m n : Nat} (state : State m n) (valid : Valid state)
    (row column : Fin m) (before : column < row) (bound : Rat) (exponent valueExponent : Nat)
    (oneLe : 1 ≤ bound) (bounded : bound ≤ (2 : Rat) ^ exponent) (norms : NormBound state bound)
    (valueBound : |state.mu row column| ≤ (2 : Rat) ^ valueExponent) :
    ((state.mu row column).den : Int) ≤ (2 : Int) ^ (exponent * m) ∧
      |(state.mu row column).num| ≤ (2 : Int) ^ (valueExponent + exponent * m) := by
  have denBound : throughDet state column ≤ (2 : Int) ^ (exponent * m) := by
    apply le_trans (prefix_determinant_binary state valid (Nat.succ_le_of_lt column.isLt) bound exponent oneLe bounded norms)
    exact pow_le_pow_right₀ (by norm_num) (Nat.mul_le_mul_left exponent (Nat.succ_le_of_lt column.isLt))
  exact binary_representation_bound _ _ (through_det_positive state valid column)
    (coefficient_has_denominator state valid row column before) _ _ denBound valueBound

theorem initialization_residual_representation {m n count : Nat} (state : State m n) (valid : Valid state)
    (countBound : count ≤ m) (original : Fin n → Int) (column : Fin n)
    (bound : Rat) (exponent : Nat) (oneLe : 1 ≤ bound) (bounded : bound ≤ (2 : Rat) ^ exponent)
    (norms : NormBound state bound) (inputNorm : norm (rationalize original) ≤ bound) :
    ((orthogonalResidual state count (rationalize original) column).den : Int) ≤ (2 : Int) ^ (exponent * count) ∧
      |(orthogonalResidual state count (rationalize original) column).num| ≤ (2 : Int) ^ (exponent + 1 + exponent * count) := by
  have residualNorm := le_trans (residual_norm_le state valid count (rationalize original)) inputNorm
  have coordinate := coordinate_abs_bound _ bound residualNorm column
  have valueBound : |orthogonalResidual state count (rationalize original) column| ≤ (2 : Rat) ^ (exponent + 1) := by
    have powerOne : (1 : Rat) ≤ 2 ^ exponent := one_le_pow₀ (by norm_num)
    rw [pow_succ]
    linarith
  exact residual_representation_binary state valid countBound original column bound exponent (exponent + 1)
    oneLe bounded norms valueBound

end Cryptopals.LllRationalDenominators62
