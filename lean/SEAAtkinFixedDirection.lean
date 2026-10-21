import SEAAtkinProjectiveCoordinate
import Mathlib.Tactic

set_option autoImplicit false

/-! Over an odd-characteristic field, a square characteristic discriminant
of an invertible 2x2 matrix gives a rational projective eigenline. The
Atkin fiber's exact nontrivial orbit will therefore rule out this case. -/
namespace Cryptopals.SEAAtkinFixedDirection

open Matrix SEAAtkinCompanion SEAPrimeProjectiveLines
open SEAAtkinProjectiveCoordinate

private theorem square_gives_eigenvector {F : Type*} [Field F]
    (a b c d : F) (twoNonzero : (2 : F) ≠ 0)
    (determinantNonzero : a*d-b*c ≠ 0)
    (square : IsSquare ((a+d)^2-4*(a*d-b*c))) :
    ∃ scalar x y : F, scalar ≠ 0 ∧ (x ≠ 0 ∨ y ≠ 0) ∧
      a*x+b*y = scalar*x ∧ c*x+d*y = scalar*y := by
  by_cases bZero : b = 0
  · have dNonzero : d ≠ 0 := by
      intro dZero
      apply determinantNonzero
      simp [bZero, dZero]
    refine ⟨d, 0, 1, dNonzero, Or.inr one_ne_zero, ?_, ?_⟩
    · simp [bZero]
    · simp
  · obtain ⟨s, hs⟩ := square
    let scalar := (a+d+s)/2
    have root : scalar^2-(a+d)*scalar+(a*d-b*c) = 0 := by
      have squareEq : s^2 = (a+d)^2-4*(a*d-b*c) := by
        simpa only [pow_two] using hs.symm
      have twice : 2*scalar = a+d+s := by
        dsimp [scalar]
        field_simp [twoNonzero]
      have difference : 2*scalar-(a+d) = s := by rw [twice]; ring
      have quadruple : (4:F) * (scalar^2-(a+d)*scalar+(a*d-b*c)) = 0 := by
        calc
          (4:F) * (scalar^2-(a+d)*scalar+(a*d-b*c)) =
              (2*scalar-(a+d))^2 - ((a+d)^2-4*(a*d-b*c)) := by ring
          _ = s^2 - ((a+d)^2-4*(a*d-b*c)) := by rw [difference]
          _ = 0 := sub_eq_zero.mpr squareEq
      have fourNonzero : (4:F) ≠ 0 := by
        simpa only [show (2:F) * 2 = 4 by norm_num] using
          mul_ne_zero twoNonzero twoNonzero
      exact (mul_eq_zero.mp quadruple).resolve_left fourNonzero
    have scalarNonzero : scalar ≠ 0 := by
      intro zero
      apply determinantNonzero
      rw [zero] at root
      simpa using root
    refine ⟨scalar, b, scalar-a, scalarNonzero, Or.inl bZero, ?_, ?_⟩
    · ring
    · linear_combination -root

theorem square_gives_fixed_direction {F : Type*} [Field F]
    (a b c d : F) (twoNonzero : (2 : F) ≠ 0)
    (determinantNonzero : a*d-b*c ≠ 0)
    (square : IsSquare ((a+d)^2-4*(a*d-b*c))) :
    ∃ direction : Option F, powerImage a b c d 1 direction = direction := by
  obtain ⟨scalar, x, y, scalarNonzero, nonzero, first, second⟩ :=
    square_gives_eigenvector a b c d twoNonzero determinantNonzero square
  let direction := coordinate x y
  obtain ⟨t, tNonzero, hx, hy⟩ := normalize x y nonzero
  let v : Fin 2 → F := ![x,y]
  let canonical : Fin 2 → F :=
    ![(representative direction).1, (representative direction).2]
  have vecEq : v = t • canonical := by
    ext i
    fin_cases i
    · simpa [v, canonical, direction, smul_eq_mul] using hx
    · simpa [v, canonical, direction, smul_eq_mul] using hy
  have eigen : matrix a b c d *ᵥ v = scalar • v := by
    ext i
    fin_cases i
    · simpa [matrix, v, mulVec, dotProduct, Fin.sum_univ_two,
        smul_eq_mul] using first
    · simpa [matrix, v, mulVec, dotProduct, Fin.sum_univ_two,
        smul_eq_mul] using second
  have canonicalEigen : matrix a b c d *ᵥ canonical =
      scalar • canonical := by
    rw [vecEq, mulVec_smul] at eigen
    ext i
    have component := congrFun eigen i
    simp only [Pi.smul_apply, smul_eq_mul] at component ⊢
    apply (mul_left_cancel₀ tNonzero)
    calc
      t * (matrix a b c d *ᵥ canonical) i =
          scalar * (t * canonical i) := component
      _ = t * (scalar * canonical i) := by ring
  refine ⟨direction, ?_⟩
  apply (power_image_fixed_iff_scalar a b c d 1 direction
    determinantNonzero).mpr
  exact ⟨scalar, scalarNonzero, by simpa [canonical] using canonicalEigen⟩

end Cryptopals.SEAAtkinFixedDirection
