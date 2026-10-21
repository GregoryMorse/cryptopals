import SchoofFrobeniusMatrix

/-! The irreducible Ψ₁₃ scan polynomial has no scalar exception:
    M² + M = I forces trace and determinant to be −1 mod 13. -/
namespace Cryptopals.SchoofPsi13MatrixIdentity

open Matrix

private instance : Fact (Nat.Prime 13) := ⟨by decide⟩

theorem scan_matrix_trace
    (M : Matrix (Fin 2) (Fin 2) (ZMod 13))
    (equation : M * M + M = 1) :
    M.trace = 12 ∧ M.det = 12 := by
  let a := M 0 0
  let b := M 0 1
  let c := M 1 0
  let d := M 1 1
  have h00 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 13) => A 0 0)
    equation
  have h01 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 13) => A 0 1)
    equation
  have h10 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 13) => A 1 0)
    equation
  simp only [Matrix.add_apply, Matrix.mul_apply, Fin.sum_univ_two,
    Matrix.one_apply] at h00 h01 h10
  have h00' : a * a + b * c + a = 1 := by
    simpa [a, b, c] using h00
  have h01' : a * b + b * d + b = 0 := by
    simpa [a, b, d] using h01
  have h10' : c * a + d * c + c = 0 := by
    simpa [a, c, d] using h10
  have hTrace : a + d = 12 := by
    by_contra bad
    have sumNonzero : a + d + 1 ≠ 0 := by
      intro zero
      apply bad
      have equalNegative : a + d = -1 := by linear_combination zero
      have minusOne : (-1 : ZMod 13) = 12 := by decide
      exact equalNegative.trans minusOne
    have hb : b = 0 := by
      have product : b * (a + d + 1) = 0 := by linear_combination h01'
      exact (mul_eq_zero.mp product).resolve_right sumNonzero
    have hc : c = 0 := by
      have product : c * (a + d + 1) = 0 := by linear_combination h10'
      exact (mul_eq_zero.mp product).resolve_right sumNonzero
    have root : a * a + a = 1 := by simpa [hb, hc] using h00'
    have noRoot : ∀ t : ZMod 13, t * t + t ≠ 1 := by decide
    exact noRoot a root
  constructor
  · simpa [Matrix.trace, Fin.sum_univ_two, a, d] using hTrace
  · have determinant : M.det = a * d - b * c := by
      simp [Matrix.det_fin_two, a, b, c, d]
    rw [determinant]
    have minusOne : (12 : ZMod 13) = -1 := by decide
    rw [minusOne] at hTrace ⊢
    linear_combination a * hTrace - h00'

end Cryptopals.SchoofPsi13MatrixIdentity
