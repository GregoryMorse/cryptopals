import SEAAtkinCompanion
import SEAPrimeProjectiveLines
import Mathlib.Tactic

set_option autoImplicit false

/-! Canonical projective coordinates for the two-dimensional Atkin
Frobenius matrix. Its power fixes a coordinate exactly when it fixes the
corresponding nonzero vector up to a nonzero scalar. -/
namespace Cryptopals.SEAAtkinProjectiveCoordinate

open Matrix SEAAtkinCompanion SEAPrimeProjectiveLines

noncomputable def powerImage {F : Type*} [Field F]
    (a b c d : F) (n : Nat) (r : Option F) : Option F :=
  let v := (matrix a b c d)^n *ᵥ
    ![(representative r).1, (representative r).2]
  coordinate (v 0) (v 1)

theorem power_image_nonzero {F : Type*} [Field F]
    (a b c d : F) (n : Nat) (r : Option F)
    (determinantNonzero : a*d-b*c ≠ 0) :
    let v := (matrix a b c d)^n *ᵥ
      ![(representative r).1, (representative r).2]
    v 0 ≠ 0 ∨ v 1 ≠ 0 := by
  have unitMatrix : IsUnit (matrix a b c d) := by
    apply (Matrix.isUnit_iff_isUnit_det _).mpr
    simpa [matrix, Matrix.det_fin_two] using
      (isUnit_iff_ne_zero.mpr determinantNonzero)
  have injective := Matrix.mulVec_injective_of_isUnit (unitMatrix.pow n)
  have originalNonzero :
      ![(representative r).1, (representative r).2] ≠ (0 : Fin 2 → F) := by
    intro equal
    have first : (representative r).1 = 0 := by
      have := congrFun equal (0 : Fin 2)
      simpa using this
    have second : (representative r).2 = 0 := by
      have := congrFun equal (1 : Fin 2)
      simpa using this
    exact (representative_nonzero r).elim (· first) (· second)
  have imageNonzero : (matrix a b c d)^n *ᵥ
      ![(representative r).1, (representative r).2] ≠ (0 : Fin 2 → F) := by
    intro equal
    apply originalNonzero
    apply injective
    simpa using equal
  by_contra failed
  have first : ((matrix a b c d)^n *ᵥ
      ![(representative r).1, (representative r).2]) 0 = 0 := by
    by_contra nonzero
    exact failed (Or.inl nonzero)
  have second : ((matrix a b c d)^n *ᵥ
      ![(representative r).1, (representative r).2]) 1 = 0 := by
    by_contra nonzero
    exact failed (Or.inr nonzero)
  apply imageNonzero
  ext i
  fin_cases i
  · simpa using first
  · simpa using second

theorem power_image_fixed_iff_scalar {F : Type*} [Field F]
    (a b c d : F) (n : Nat) (r : Option F)
    (determinantNonzero : a*d-b*c ≠ 0) :
    powerImage a b c d n r = r ↔
      ∃ scalar : F, scalar ≠ 0 ∧
        (matrix a b c d)^n *ᵥ
          ![(representative r).1, (representative r).2] =
          scalar • ![(representative r).1, (representative r).2] := by
  let v := (matrix a b c d)^n *ᵥ
    ![(representative r).1, (representative r).2]
  have nonzero := power_image_nonzero a b c d n r determinantNonzero
  have normalized := same_line_iff_coordinate_eq
    (v 0) (v 1) (representative r).1 (representative r).2
    nonzero (representative_nonzero r)
  rw [coordinate_representative] at normalized
  change coordinate (v 0) (v 1) = r ↔ _
  rw [← normalized]
  unfold SameLine
  constructor
  · rintro ⟨scalar, scalarNonzero, first, second⟩
    refine ⟨scalar, scalarNonzero, ?_⟩
    ext i
    fin_cases i
    · simpa [v, smul_eq_mul] using first
    · simpa [v, smul_eq_mul] using second
  · rintro ⟨scalar, scalarNonzero, equal⟩
    refine ⟨scalar, scalarNonzero, ?_, ?_⟩
    · have := congrFun equal (0 : Fin 2)
      simpa [v, smul_eq_mul] using this
    · have := congrFun equal (1 : Fin 2)
      simpa [v, smul_eq_mul] using this

theorem power_image_zero {F : Type*} [Field F]
    (a b c d : F) (r : Option F) :
    powerImage a b c d 0 r = r := by
  simp [powerImage, coordinate_representative]

theorem power_image_succ {F : Type*} [Field F]
    (a b c d : F) (n : Nat) (r : Option F)
    (determinantNonzero : a*d-b*c ≠ 0) :
    powerImage a b c d (n+1) r =
      powerImage a b c d 1 (powerImage a b c d n r) := by
  let A := matrix a b c d
  let v : Fin 2 → F := ![(representative r).1, (representative r).2]
  let w := A^n *ᵥ v
  let s := powerImage a b c d n r
  have nonzero : w 0 ≠ 0 ∨ w 1 ≠ 0 :=
    power_image_nonzero a b c d n r determinantNonzero
  obtain ⟨t, tNonzero, first, second⟩ := normalize (w 0) (w 1) nonzero
  have coordinates : coordinate (w 0) (w 1) = s := rfl
  have vector : w = t • ![(representative s).1, (representative s).2] := by
    ext i
    fin_cases i
    · simpa [coordinates, smul_eq_mul] using first
    · simpa [coordinates, smul_eq_mul] using second
  have product : A^(n+1) *ᵥ v =
      t • (A *ᵥ ![(representative s).1, (representative s).2]) := by
    rw [pow_succ', ← mulVec_mulVec]
    change A *ᵥ w = _
    rw [vector, mulVec_smul]
  change coordinate ((A^(n+1) *ᵥ v) 0) ((A^(n+1) *ᵥ v) 1) =
    coordinate ((A^1 *ᵥ ![(representative s).1, (representative s).2]) 0)
      ((A^1 *ᵥ ![(representative s).1, (representative s).2]) 1)
  rw [product]
  simpa only [pow_one, Pi.smul_apply, smul_eq_mul] using
    coordinate_scale
      ((A *ᵥ ![(representative s).1, (representative s).2]) 0)
      ((A *ᵥ ![(representative s).1, (representative s).2]) 1)
      t tNonzero

theorem power_image_eq_iterate {F : Type*} [Field F]
    (a b c d : F) (n : Nat) (r : Option F)
    (determinantNonzero : a*d-b*c ≠ 0) :
    powerImage a b c d n r =
      (powerImage a b c d 1)^[n] r := by
  induction n with
  | zero => simp [power_image_zero]
  | succ n ih =>
      rw [power_image_succ a b c d n r determinantNonzero, ih]
      rw [Function.iterate_succ_apply']

end Cryptopals.SEAAtkinProjectiveCoordinate
