import ConcreteLll62SourceBridge
import LllBasisFullRank62

set_option autoImplicit false

/-! Structural full rank of the actual host-shaped basis. No large
determinant expansion or numerical rank oracle is used. -/
namespace Cryptopals.ConcreteLll62FullRank

def basis : Matrix (Fin 22) (Fin 22) Rat :=
  fun row column => (ConcreteLll62SourceBridge.hostCell row column : Rat)

theorem basis_eq_general :
    basis = LllBasisFullRank62.matrix 20
      (ConcreteBiasedECDSA62.q : Rat) (ConcreteBiasedECDSA62.scale : Rat)
      (fun i => (ConcreteBiasedECDSA62.t i : Rat))
      (fun i => (ConcreteBiasedECDSA62.u i : Rat)) := by
  funext row column
  simp only [basis, LllBasisFullRank62.matrix, ConcreteLll62SourceBridge.hostCell]
  split_ifs <;> simp

theorem basis_lower_triangular : basis.IsLowerTriangular := by
  rw [basis_eq_general]
  exact LllBasisFullRank62.lower_triangular _ _ _ _ _

theorem basis_diagonal (row : Fin 22) :
    basis row row =
      if row.val < 20 then ((ConcreteBiasedECDSA62.q * ConcreteBiasedECDSA62.scale : Int) : Rat)
      else if row.val = 20 then 1 else (ConcreteBiasedECDSA62.q : Rat) := by
  rw [basis_eq_general, LllBasisFullRank62.diagonal]
  simp

theorem diagonal_nonzero (row : Fin 22) : basis row row ≠ 0 := by
  rw [basis_diagonal]
  split
  · norm_num [ConcreteBiasedECDSA62.q, ConcreteBiasedECDSA62.scale]
  · split
    · norm_num
    · norm_num [ConcreteBiasedECDSA62.q]

theorem determinant_nonzero : basis.det ≠ 0 := by
  rw [Matrix.det_of_isLowerTriangular basis basis_lower_triangular]
  exact Finset.prod_ne_zero_iff.mpr (fun row _ => diagonal_nonzero row)

theorem rows_linearly_independent : LinearIndependent Rat (fun row => basis row) := by
  exact Matrix.linearIndependent_rows_of_det_ne_zero determinant_nonzero

end Cryptopals.ConcreteLll62FullRank
