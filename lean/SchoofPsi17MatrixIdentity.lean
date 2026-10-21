import SchoofPsi17Frobenius

/-! The proposed 17-residue Frobenius equation has no scalar exception:
X² − 13X + 10 is irreducible over F₁₇. Thus a checked group scan for
this equation determines both matrix invariants. -/
namespace Cryptopals.SchoofPsi17MatrixIdentity

open Matrix

private instance : Fact (Nat.Prime 17) := ⟨by decide⟩

theorem scan_matrix_trace
    (M : Matrix (Fin 2) (Fin 2) (ZMod 17))
    (equation : M * M + (10 : ZMod 17) • (1 : Matrix (Fin 2) (Fin 2) (ZMod 17)) =
      (13 : ZMod 17) • M) :
    M.trace = 13 ∧ M.det = 10 := by
  let a := M 0 0
  let b := M 0 1
  let c := M 1 0
  let d := M 1 1
  have h00 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 17) => A 0 0)
    equation
  have h01 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 17) => A 0 1)
    equation
  have h10 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 17) => A 1 0)
    equation
  simp only [Matrix.add_apply, Matrix.mul_apply, Fin.sum_univ_two,
    Matrix.smul_apply, Matrix.one_apply] at h00 h01 h10
  have h00' : a * a + b * c + 10 = 13 * a := by
    simpa [a, b, c] using h00
  have h01' : a * b + b * d = 13 * b := by
    simpa [a, b, d] using h01
  have h10' : c * a + d * c = 13 * c := by
    simpa [a, c, d] using h10
  have hTrace : a + d = 13 := by
    by_contra bad
    have sumNonzero : a + d - 13 ≠ 0 := by
      intro zero
      apply bad
      exact sub_eq_zero.mp zero
    have hb : b = 0 := by
      have product : b * (a + d - 13) = 0 := by
        linear_combination h01'
      exact (mul_eq_zero.mp product).resolve_right sumNonzero
    have hc : c = 0 := by
      have product : c * (a + d - 13) = 0 := by
        linear_combination h10'
      exact (mul_eq_zero.mp product).resolve_right sumNonzero
    have root : a * a - 13 * a + 10 = 0 := by
      have reduced : a * a + 10 = 13 * a := by
        simpa [hb, hc] using h00'
      linear_combination reduced
    have noRoot : ∀ t : ZMod 17, t * t - 13 * t + 10 ≠ 0 := by decide
    exact noRoot a root
  constructor
  · simpa [Matrix.trace, Fin.sum_univ_two, a, d] using hTrace
  · have determinant : M.det = a * d - b * c := by
      simp [Matrix.det_fin_two, a, b, c, d]
    rw [determinant]
    linear_combination a * hTrace - h00'

end Cryptopals.SchoofPsi17MatrixIdentity
