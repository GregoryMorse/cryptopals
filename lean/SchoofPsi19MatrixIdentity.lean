import SchoofPsi19Frobenius

/-! The proposed 19-residue Frobenius equation has no scalar exception:
X² − 8X + 17 is irreducible over F_19. Thus a checked group scan for
this equation determines both matrix invariants. -/
namespace Cryptopals.SchoofPsi19MatrixIdentity

open Matrix

private instance : Fact (Nat.Prime 19) := ⟨by decide⟩

theorem scan_matrix_trace
    (M : Matrix (Fin 2) (Fin 2) (ZMod 19))
    (equation : M * M + (17 : ZMod 19) • (1 : Matrix (Fin 2) (Fin 2) (ZMod 19)) =
      (8 : ZMod 19) • M) :
    M.trace = 8 ∧ M.det = 17 := by
  let a := M 0 0
  let b := M 0 1
  let c := M 1 0
  let d := M 1 1
  have h00 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 19) => A 0 0)
    equation
  have h01 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 19) => A 0 1)
    equation
  have h17 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 19) => A 1 0)
    equation
  simp only [Matrix.add_apply, Matrix.mul_apply, Fin.sum_univ_two,
    Matrix.smul_apply, Matrix.one_apply] at h00 h01 h17
  have h00' : a * a + b * c + 17 = 8 * a := by
    simpa [a, b, c] using h00
  have h01' : a * b + b * d = 8 * b := by
    simpa [a, b, d] using h01
  have h17' : c * a + d * c = 8 * c := by
    simpa [a, c, d] using h17
  have hTrace : a + d = 8 := by
    by_contra bad
    have sumNonzero : a + d - 8 ≠ 0 := by
      intro zero
      apply bad
      exact sub_eq_zero.mp zero
    have hb : b = 0 := by
      have product : b * (a + d - 8) = 0 := by
        linear_combination h01'
      exact (mul_eq_zero.mp product).resolve_right sumNonzero
    have hc : c = 0 := by
      have product : c * (a + d - 8) = 0 := by
        linear_combination h17'
      exact (mul_eq_zero.mp product).resolve_right sumNonzero
    have root : a * a - 8 * a + 17 = 0 := by
      have reduced : a * a + 17 = 8 * a := by
        simpa [hb, hc] using h00'
      linear_combination reduced
    have noRoot : ∀ t : ZMod 19, t * t - 8 * t + 17 ≠ 0 := by decide
    exact noRoot a root
  constructor
  · simpa [Matrix.trace, Fin.sum_univ_two, a, d] using hTrace
  · have determinant : M.det = a * d - b * c := by
      simp [Matrix.det_fin_two, a, b, c, d]
    rw [determinant]
    linear_combination a * hTrace - h00'

end Cryptopals.SchoofPsi19MatrixIdentity
