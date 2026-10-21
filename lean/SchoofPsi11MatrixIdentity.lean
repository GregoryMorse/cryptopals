import SchoofFrobeniusMatrix

/-! The matrix consequences of π² + 7 = 3π on eleven-torsion.
    Unlike the seven-torsion scan, the polynomial splits over F₁₁;
    scalar actions 4I and 10I must be excluded separately. -/
namespace Cryptopals.SchoofPsi11MatrixIdentity

open Matrix

private instance : Fact (Nat.Prime 11) := ⟨by decide⟩

theorem scan_three_matrix_cases
    (M : Matrix (Fin 2) (Fin 2) (ZMod 11))
    (equation : M * M + (7 : ZMod 11) • 1 =
      (3 : ZMod 11) • M) :
    (M.trace = 3 ∧ M.det = 7) ∨
      M = (4 : ZMod 11) • 1 ∨ M = (10 : ZMod 11) • 1 := by
  let a := M 0 0
  let b := M 0 1
  let c := M 1 0
  let d := M 1 1
  have h00 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 11) => A 0 0)
    equation
  have h01 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 11) => A 0 1)
    equation
  have h10 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 11) => A 1 0)
    equation
  have h11 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 11) => A 1 1)
    equation
  simp only [Matrix.add_apply, Matrix.mul_apply, Fin.sum_univ_two,
    Matrix.one_apply, Matrix.smul_apply, smul_eq_mul] at h00 h01 h10 h11
  have h00' : a * a + b * c + 7 = 3 * a := by
    simpa [a, b, c] using h00
  have h01' : a * b + b * d = 3 * b := by
    simpa [a, b, d] using h01
  have h10' : c * a + d * c = 3 * c := by
    simpa [a, c, d] using h10
  have h11' : c * b + d * d + 7 = 3 * d := by
    simpa [b, c, d] using h11
  by_cases hTrace : a + d = 3
  · left
    constructor
    · simpa [Matrix.trace, Fin.sum_univ_two, a, d] using hTrace
    · have determinant : M.det = a * d - b * c := by
        simp [Matrix.det_fin_two, a, b, c, d]
      rw [determinant]
      linear_combination a * hTrace - h00'
  · have hb : b = 0 := by
      have product : b * (a + d - 3) = 0 := by linear_combination h01'
      rcases mul_eq_zero.mp product with zero | zero
      · exact zero
      · exact False.elim (hTrace (sub_eq_zero.mp zero))
    have hc : c = 0 := by
      have product : c * (a + d - 3) = 0 := by linear_combination h10'
      rcases mul_eq_zero.mp product with zero | zero
      · exact zero
      · exact False.elim (hTrace (sub_eq_zero.mp zero))
    have haRoot : a = 4 ∨ a = 10 := by
      have root : a * a + 7 = 3 * a := by simpa [hb, hc] using h00'
      have allRoots : ∀ t : ZMod 11,
          t * t + 7 = 3 * t → t = 4 ∨ t = 10 := by decide
      exact allRoots a root
    have hdRoot : d = 4 ∨ d = 10 := by
      have root : d * d + 7 = 3 * d := by simpa [hb, hc] using h11'
      have allRoots : ∀ t : ZMod 11,
          t * t + 7 = 3 * t → t = 4 ∨ t = 10 := by decide
      exact allRoots d root
    rcases haRoot with ha | ha <;> rcases hdRoot with hd | hd
    · right; left
      ext i j
      fin_cases i <;> fin_cases j <;>
        simp [Matrix.smul_apply, a, b, c, d,
          ha, hd, hb, hc]
    · exact False.elim (hTrace (by rw [ha, hd]; decide))
    · exact False.elim (hTrace (by rw [ha, hd]; decide))
    · right; right
      ext i j
      fin_cases i <;> fin_cases j <;>
        simp [Matrix.smul_apply, a, b, c, d,
          ha, hd, hb, hc]

end Cryptopals.SchoofPsi11MatrixIdentity
