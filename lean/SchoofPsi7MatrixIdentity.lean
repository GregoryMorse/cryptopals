import SchoofFrobeniusMatrix

/-! The exact matrix invariants forced by the published seventh-torsion
    trace-scan equation. This is a finite algebraic implication; the
    quotient-ring computation establishing that equation for the curve
    remains a separate obligation. -/
namespace Cryptopals.SchoofPsi7MatrixIdentity

open Matrix

private instance : Fact (Nat.Prime 7) := ⟨by decide⟩

/-- Over `F₇`, the polynomial `X² - 4X + 1` has no root. Thus a
    two-dimensional operator satisfying it has exactly that characteristic
    polynomial; there is no scalar-matrix exceptional case. -/
theorem scan_four_trace_four_det_one :
    ∀ M : Matrix (Fin 2) (Fin 2) (ZMod 7),
      M * M + 1 = (4 : ZMod 7) • M →
        M.trace = 4 ∧ M.det = 1 := by
  intro M equation
  have noRoot : ∀ x : ZMod 7, x * x + 1 ≠ 4 * x := by decide
  let a := M 0 0
  let b := M 0 1
  let c := M 1 0
  let d := M 1 1
  have h00 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 7) => A 0 0) equation
  have h01 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 7) => A 0 1) equation
  have h10 := congrArg (fun A : Matrix (Fin 2) (Fin 2) (ZMod 7) => A 1 0) equation
  simp only [Matrix.add_apply, Matrix.mul_apply, Fin.sum_univ_two,
    Matrix.one_apply, Matrix.smul_apply, smul_eq_mul] at h00 h01 h10
  have h00' : a * a + b * c + 1 = 4 * a := by simpa [a, b, c] using h00
  have h01' : a * b + b * d = 4 * b := by simpa [a, b, d] using h01
  have h10' : c * a + d * c = 4 * c := by simpa [a, c, d] using h10
  have trace : a + d = 4 := by
    by_contra hsum
    have hb : b = 0 := by
      have product : b * (a + d - 4) = 0 := by linear_combination h01'
      rcases mul_eq_zero.mp product with zero | zero
      · exact zero
      · exact False.elim (hsum (sub_eq_zero.mp zero))
    have hc : c = 0 := by
      have product : c * (a + d - 4) = 0 := by linear_combination h10'
      rcases mul_eq_zero.mp product with zero | zero
      · exact zero
      · exact False.elim (hsum (sub_eq_zero.mp zero))
    have root : a * a + 1 = 4 * a := by simpa [hb, hc] using h00'
    exact noRoot a root
  constructor
  · simpa [Matrix.trace, Fin.sum_univ_two, a, d] using trace
  · have determinant : M.det = a * d - b * c := by
      simp [Matrix.det_fin_two, a, b, c, d]
    rw [determinant]
    linear_combination a * trace - h00'

/-- A single equation on every genuine seven-torsion point would certify
    both missing geometric invariants of its actual Frobenius matrix. -/
theorem invariants_of_scan_four_action
    {G : Type*} [AddCommGroup G] [Module (ZMod 7) G]
    (coordinates : G ≃ₗ[ZMod 7] (Fin 2 → ZMod 7))
    (f : G →ₗ[ZMod 7] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod 7))
    (represents : ∀ point : G,
      coordinates (f point) = M *ᵥ coordinates point)
    (scan : ∀ point : G,
      f (f point) + point = 4 • f point) :
    M.trace = 4 ∧ M.det = 1 := by
  have matrixEquation : M * M + 1 = (4 : ZMod 7) • M := by
    apply (Matrix.ext_iff_mulVec).2
    intro v
    let point := coordinates.symm v
    have hp : coordinates point = v :=
      coordinates.apply_symm_apply v
    calc
      (M * M + 1) *ᵥ v = M *ᵥ (M *ᵥ v) + v := by
        rw [Matrix.add_mulVec, Matrix.one_mulVec, Matrix.mulVec_mulVec]
      _ = M *ᵥ (M *ᵥ coordinates point) + coordinates point := by rw [hp]
      _ = M *ᵥ coordinates (f point) + coordinates point := by
        rw [represents point]
      _ = coordinates (f (f point)) + coordinates point := by
        rw [represents (f point)]
      _ = coordinates (f (f point) + point) := by rw [map_add]
      _ = coordinates (4 • f point) := by rw [scan point]
      _ = (4 : ZMod 7) • (M *ᵥ v) := by
        rw [map_nsmul, represents point, hp]
        ext i
        simp
      _ = ((4 : ZMod 7) • M) *ᵥ v := by rw [Matrix.smul_mulVec]
  exact scan_four_trace_four_det_one M matrixEquation

end Cryptopals.SchoofPsi7MatrixIdentity
