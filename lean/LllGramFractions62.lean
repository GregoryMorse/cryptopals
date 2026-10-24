import LllAdjugateProjection62

set_option autoImplicit false

/-! Exact integer denominators supplied by adjacent prefix Gram
determinants for stored orthogonal coordinates, norms and used mu cells. -/
namespace Cryptopals.LllGramFractions62

open LllGramSchmidtUpdates62 LllReductionState62 LllGramDeterminant62 LllAdjugateProjection62
open scoped BigOperators Matrix

def beforeDet {m n : Nat} (state : State m n) (row : Fin m) : Int :=
  (gram state.basis row.val (Nat.le_of_lt row.isLt)).det

def throughDet {m n : Nat} (state : State m n) (row : Fin m) : Int :=
  (gram state.basis (row.val + 1) (Nat.succ_le_of_lt row.isLt)).det

def coefficientNumerator {m n : Nat} (state : State m n) (row column : Fin m) : Int :=
  state.basis row ⬝ᵥ projectionNumerator state.basis (Nat.le_of_lt column.isLt) (state.basis column)

theorem before_det_positive {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    0 < beforeDet state row := determinant_positive state valid _

theorem through_det_positive {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    0 < throughDet state row := determinant_positive state valid _

theorem through_eq_before_mul_norm {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    (throughDet state row : Rat) = (beforeDet state row : Rat) * state.norms row := by
  have through := determinant_eq_norm_product state valid (Nat.succ_le_of_lt row.isLt)
  rw [Fin.prod_univ_castSucc] at through
  have prior := determinant_eq_norm_product state valid (Nat.le_of_lt row.isLt)
  change (throughDet state row : Rat) =
    (∏ i : Fin row.val, state.norms ⟨i.val, by omega⟩) * state.norms row at through
  change (beforeDet state row : Rat) = (∏ i : Fin row.val, state.norms ⟨i.val, by omega⟩) at prior
  rw [← prior] at through
  exact through

theorem norm_ratio {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    state.norms row = (throughDet state row : Rat) / (beforeDet state row : Rat) := by
  have nonzero : (beforeDet state row : Rat) ≠ 0 := by exact_mod_cast ne_of_gt (before_det_positive state valid row)
  apply (eq_div_iff nonzero).mpr
  rw [through_eq_before_mul_norm state valid row]
  ring

theorem norm_scaled_integer {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) :
    state.norms row * (beforeDet state row : Rat) = (throughDet state row : Rat) := by
  rw [through_eq_before_mul_norm state valid row]
  ring

theorem orthogonal_coordinate_scaled_integer {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (column : Fin n) :
    state.orthogonal row column * (beforeDet state row : Rat) =
      (projectionNumerator state.basis (Nat.le_of_lt row.isLt) (state.basis row) column : Rat) := by
  have coordinate := congrFun (scaled_orthogonal_integer state valid row) column
  simpa only [beforeDet, Pi.smul_apply, smul_eq_mul, rationalize, mul_comm] using coordinate

theorem coefficient_scaled_integer {m n : Nat} (state : State m n) (valid : Valid state)
    (row column : Fin m) (before : column < row) :
    state.mu row column * (throughDet state column : Rat) = (coefficientNumerator state row column : Rat) := by
  have dot := basis_dot_orthogonal state valid row column
  rw [triangular_below _ _ _ before] at dot
  calc
    _ = (beforeDet state column : Rat) * (state.mu row column * state.norms column) := by
      rw [through_eq_before_mul_norm state valid column]
      ring
    _ = (beforeDet state column : Rat) * (rationalize (state.basis row) ⬝ᵥ state.orthogonal column) := by rw [dot]
    _ = rationalize (state.basis row) ⬝ᵥ ((beforeDet state column : Rat) • state.orthogonal column) := by
      rw [dotProduct_smul]
      rfl
    _ = (coefficientNumerator state row column : Rat) := by
      rw [show ((beforeDet state column : Rat) • state.orthogonal column) =
        rationalize (projectionNumerator state.basis (Nat.le_of_lt column.isLt) (state.basis column)) from
          scaled_orthogonal_integer state valid column, rational_dot_cast]
      rfl

end Cryptopals.LllGramFractions62
