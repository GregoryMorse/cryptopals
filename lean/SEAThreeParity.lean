import SEAThreeProjective
import Mathlib.LinearAlgebra.Projectivization.Basic

/-! The determinant character of GL₂(F₃) agrees with the sign of its
    permutation of the four projective lines. -/
namespace Cryptopals.SEAThreeParity

open Cryptopals.SEAThreeProjective
open scoped Matrix

theorem image_injective_of_det_ne_zero :
    ∀ a b c d : ZMod 3, a * d - b * c ≠ 0 →
      Function.Injective (image a b c d) := by
  decide

noncomputable def imagePerm (a b c d : ZMod 3)
    (nonzero : a * d - b * c ≠ 0) : Equiv.Perm (Fin 4) :=
  Equiv.ofBijective (image a b c d)
    (Finite.injective_iff_bijective.mp
      (image_injective_of_det_ne_zero a b c d nonzero))

theorem imagePerm_apply (a b c d : ZMod 3)
    (nonzero : a * d - b * c ≠ 0) (i : Fin 4) :
    imagePerm a b c d nonzero i = image a b c d i := rfl

theorem determinant_one_iff_even_perm :
    ∀ a b c d : ZMod 3, ∀ nonzero : a * d - b * c ≠ 0,
      a * d - b * c = 1 ↔ (imagePerm a b c d nonzero).sign = 1 := by
  decide

def representative (point : Fin 4) : Fin 2 → ZMod 3 :=
  fun coordinate =>
    if coordinate = 0 then
      (if point = 0 then 0 else 1)
    else
      (if point = 0 then 1 else (point.val - 1 : ℕ))

def matrix (a b c d : ZMod 3) : Matrix (Fin 2) (Fin 2) (ZMod 3) :=
  !![a, b; c, d]

theorem representative_nonzero (point : Fin 4) :
    representative point ≠ 0 := by
  fin_cases point <;> decide

theorem image_represents_matrix_projective_action :
    ∀ a b c d : ZMod 3, a * d - b * c ≠ 0 →
      ∀ point : Fin 4,
        ∃ scalar : ZMod 3, scalar ≠ 0 ∧
          (matrix a b c d) *ᵥ representative point =
            scalar • representative (image a b c d point) := by
  decide

theorem representative_lines_distinct :
    ∀ i j : Fin 4,
      (∃ scalar : ZMod 3,
        scalar • representative j = representative i) → i = j := by
  decide

theorem representative_lines_cover :
    ∀ vector : Fin 2 → ZMod 3, vector ≠ 0 →
      ∃ i : Fin 4, ∃ scalar : ZMod 3,
        scalar ≠ 0 ∧ vector = scalar • representative i := by
  decide

noncomputable def lineEquiv :
    Fin 4 ≃ Projectivization (ZMod 3) (Fin 2 → ZMod 3) := by
  let line : Fin 4 → Projectivization (ZMod 3) (Fin 2 → ZMod 3) :=
    fun i => Projectivization.mk (ZMod 3)
      (representative i) (representative_nonzero i)
  have injective : Function.Injective line := by
    intro i j equal
    exact representative_lines_distinct i j
      ((Projectivization.mk_eq_mk_iff' (ZMod 3)
        (representative i) (representative j)
        (representative_nonzero i) (representative_nonzero j)).mp equal)
  have surjective : Function.Surjective line := by
    intro target
    induction target using Projectivization.ind with
    | h vector nonzero =>
      obtain ⟨i, scalar, scalar_ne, same⟩ :=
        representative_lines_cover vector nonzero
      refine ⟨i, ?_⟩
      exact (Projectivization.mk_eq_mk_iff' (ZMod 3)
        (representative i) vector
        (representative_nonzero i) nonzero).mpr
          ⟨scalar⁻¹, by
            rw [same]
            simp [smul_smul, inv_mul_cancel₀ scalar_ne]⟩
  exact Equiv.ofBijective line ⟨injective, surjective⟩

theorem matrix_det (a b c d : ZMod 3) :
    (matrix a b c d).det = a * d - b * c := by
  simp [matrix, Matrix.det_fin_two]

theorem matrix_eq_of_entries
    (M : Matrix (Fin 2) (Fin 2) (ZMod 3)) :
    M = matrix (M 0 0) (M 0 1) (M 1 0) (M 1 1) := by
  ext i j
  fin_cases i <;> fin_cases j <;> rfl

theorem matrix_mulVec_injective (a b c d : ZMod 3)
    (nonzero : a * d - b * c ≠ 0) :
    Function.Injective (matrix a b c d).mulVecLin := by
  apply Matrix.mulVec_injective_iff_isUnit.mpr
  apply (Matrix.isUnit_iff_isUnit_det (matrix a b c d)).mpr
  rw [matrix_det]
  exact isUnit_iff_ne_zero.mpr nonzero

theorem lineEquiv_apply (point : Fin 4) :
    lineEquiv point = Projectivization.mk (ZMod 3)
      (representative point) (representative_nonzero point) := rfl

theorem lineEquiv_matrix_action (a b c d : ZMod 3)
    (nonzero : a * d - b * c ≠ 0) (point : Fin 4) :
    Projectivization.map (matrix a b c d).mulVecLin
        (matrix_mulVec_injective a b c d nonzero) (lineEquiv point) =
      lineEquiv (imagePerm a b c d nonzero point) := by
  obtain ⟨scalar, scalar_ne, action⟩ :=
    image_represents_matrix_projective_action
      a b c d nonzero point
  rw [lineEquiv_apply, Projectivization.map_mk,
    lineEquiv_apply, imagePerm_apply]
  apply (Projectivization.mk_eq_mk_iff' (ZMod 3) _ _ _ _).mpr
  refine ⟨scalar, ?_⟩
  rw [show (matrix a b c d).mulVecLin (representative point) =
    (matrix a b c d) *ᵥ representative point from rfl,
    action]

end Cryptopals.SEAThreeParity
