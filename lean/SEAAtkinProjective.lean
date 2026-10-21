import SEAAtkinCompanion

/-! Irreducible two-dimensional Frobenius has uniform projective orbits.
A power fixes any line precisely when it is scalar: it commutes with A,
and every nonzero vector is cyclic. This is the linear-algebra part of the
Atkin factor-degree argument, independent of the modular-fiber bridge.
-/
namespace Cryptopals.SEAAtkinProjective

open Matrix SEAAtkinCompanion

theorem eigenvector_forces_square {F : Type*} [Field F]
    (a b c d x y scalar : F) (nonzero : x ≠ 0 ∨ y ≠ 0)
    (first : a*x+b*y = scalar*x) (second : c*x+d*y = scalar*y) :
    IsSquare ((a+d)^2-4*(a*d-b*c)) := by
  have root : scalar^2-(a+d)*scalar+(a*d-b*c) = 0 := by
    rcases nonzero with hx | hy
    · apply (mul_eq_zero.mp (show
        (scalar^2-(a+d)*scalar+(a*d-b*c))*x = 0 by
          linear_combination (d-scalar)*first-b*second)).resolve_right hx
    · apply (mul_eq_zero.mp (show
        (scalar^2-(a+d)*scalar+(a*d-b*c))*y = 0 by
          linear_combination (a-scalar)*second-c*first)).resolve_right hy
  refine ⟨2*scalar-a-d, ?_⟩
  linear_combination -4*root

def cyclic {F : Type*} [Ring F] (a b c d x y : F) : Matrix (Fin 2) (Fin 2) F :=
  !![x, a*x+b*y; y, c*x+d*y]

theorem every_vector_cyclic {F : Type*} [Field F] (a b c d x y : F)
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (nonzero : x ≠ 0 ∨ y ≠ 0) : IsUnit (cyclic a b c d x y) := by
  apply (Matrix.isUnit_iff_isUnit_det _).mpr
  apply isUnit_iff_ne_zero.mpr
  intro zero
  have determinant : x*(c*x+d*y)-(a*x+b*y)*y = 0 := by
    simpa [cyclic, Matrix.det_fin_two] using zero
  apply nonsquare
  by_cases hx : x = 0
  · have hy : y ≠ 0 := nonzero.resolve_left (not_not.mpr hx)
    apply eigenvector_forces_square a b c d x y ((c*x+d*y)/y) nonzero
    · have vanishes : a*x+b*y = 0 := by
        apply (mul_eq_zero.mp (show (a*x+b*y)*y = 0 by
          rw [hx] at determinant ⊢
          linear_combination -determinant)).resolve_right hy
      rw [vanishes, hx, mul_zero]
    · field_simp
  · apply eigenvector_forces_square a b c d x y ((a*x+b*y)/x) nonzero
    · field_simp
    · rw [div_mul_eq_mul_div]
      apply (eq_div_iff hx).mpr
      linear_combination determinant

theorem commuting_line_fix_is_scalar {F : Type*} [Field F]
    (a b c d : F) (B : Matrix (Fin 2) (Fin 2) F) (x y scalar : F)
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (nonzero : x ≠ 0 ∨ y ≠ 0)
    (commutes : B * matrix a b c d = matrix a b c d * B)
    (fixes : B *ᵥ ![x,y] = scalar • ![x,y]) : B = scalar • 1 := by
  have next : B *ᵥ (matrix a b c d *ᵥ ![x,y]) =
      scalar • (matrix a b c d *ᵥ ![x,y]) := by
    rw [mulVec_mulVec, commutes, ← mulVec_mulVec, fixes, mulVec_smul]
  have columns : B * cyclic a b c d x y = (scalar • 1) * cyclic a b c d x y := by
    ext i j
    fin_cases j
    · fin_cases i
      · simpa [cyclic, mul_apply, mulVec, dotProduct, Fin.sum_univ_two] using
          congrFun fixes (0 : Fin 2)
      · simpa [cyclic, mul_apply, mulVec, dotProduct, Fin.sum_univ_two] using
          congrFun fixes (1 : Fin 2)
    · fin_cases i
      · simpa [cyclic, matrix, mul_apply, mulVec, dotProduct, Fin.sum_univ_two, mul_comm] using
          congrFun next (0 : Fin 2)
      · simpa [cyclic, matrix, mul_apply, mulVec, dotProduct, Fin.sum_univ_two, mul_comm] using
          congrFun next (1 : Fin 2)
  exact (every_vector_cyclic a b c d x y nonsquare nonzero).mul_right_cancel columns

theorem power_fixes_line_iff_scalar {F : Type*} [Field F]
    (a b c d x y scalar : F) (n : Nat)
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (nonzero : x ≠ 0 ∨ y ≠ 0) :
    (matrix a b c d)^n *ᵥ ![x,y] = scalar • ![x,y] ↔
      (matrix a b c d)^n = scalar • 1 := by
  constructor
  · intro fixes
    apply commuting_line_fix_is_scalar a b c d _ x y scalar nonsquare nonzero _ fixes
    exact (Commute.refl (matrix a b c d)).pow_left n |>.eq
  · intro equal
    rw [equal, smul_mulVec, one_mulVec]

theorem every_line_has_exact_projective_order {F : Type*} [Field F]
    (a b c d x y : F) (n : Nat)
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (nonzero : x ≠ 0 ∨ y ≠ 0)
    (order : HasProjectiveOrder (matrix a b c d) n) :
    (∃ scalar : F, scalar ≠ 0 ∧ (matrix a b c d)^n *ᵥ ![x,y] = scalar • ![x,y]) ∧
      ∀ k : Nat, 0 < k → k < n →
        ¬ ∃ scalar : F, scalar ≠ 0 ∧ (matrix a b c d)^k *ᵥ ![x,y] = scalar • ![x,y] := by
  simpa only [power_fixes_line_iff_scalar a b c d x y _ _ nonsquare nonzero] using
    order.2

/-- For an irreducible two-dimensional action, the exact orbit length of
one nonzero projective line determines the matrix's projective order. -/
theorem one_line_period_iff_projective_order {F : Type*} [Field F]
    (a b c d x y : F) (n : Nat) (positive : 0 < n)
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (nonzero : x ≠ 0 ∨ y ≠ 0) :
    HasProjectiveOrder (matrix a b c d) n ↔
      (∃ scalar : F, scalar ≠ 0 ∧
        (matrix a b c d)^n *ᵥ ![x,y] = scalar • ![x,y]) ∧
      ∀ k : Nat, 0 < k → k < n →
        ¬ ∃ scalar : F, scalar ≠ 0 ∧
          (matrix a b c d)^k *ᵥ ![x,y] = scalar • ![x,y] := by
  constructor
  · intro order
    exact every_line_has_exact_projective_order a b c d x y n
      nonsquare nonzero order
  · rintro ⟨period, minimal⟩
    refine ⟨positive, ?_, ?_⟩
    · obtain ⟨scalar, scalarNonzero, fixes⟩ := period
      exact ⟨scalar, scalarNonzero,
        (power_fixes_line_iff_scalar a b c d x y scalar n
          nonsquare nonzero).mp fixes⟩
    · intro k kPositive kSmall scalarPeriod
      obtain ⟨scalar, scalarNonzero, equal⟩ := scalarPeriod
      exact minimal k kPositive kSmall
        ⟨scalar, scalarNonzero,
          (power_fixes_line_iff_scalar a b c d x y scalar k
            nonsquare nonzero).mpr equal⟩

end Cryptopals.SEAAtkinProjective
