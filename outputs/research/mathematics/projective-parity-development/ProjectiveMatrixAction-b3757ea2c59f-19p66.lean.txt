import SEAAtkinProjectiveCoordinate
import Mathlib.LinearAlgebra.Matrix.GeneralLinearGroup.Defs

set_option autoImplicit false

/-! The genuine GL2 action in the existing (r,-1) projective convention,
and complete elementary decompositions including a zero leading pivot. -/
namespace Cryptopals.ProjectiveMatrixAction

open Matrix SEAPrimeProjectiveLines

variable {F : Type*} [Field F]

def vector (r : Option F) : Fin 2 → F :=
  ![(representative r).1, (representative r).2]

theorem vector_nonzero (r : Option F) : vector r ≠ 0 := by
  intro equal
  have first := congrFun equal (0 : Fin 2)
  have second := congrFun equal (1 : Fin 2)
  exact (representative_nonzero r).elim
    (fun h => h (by simpa [vector] using first))
    (fun h => h (by simpa [vector] using second))

theorem image_nonzero (g : GL (Fin 2) F) (r : Option F) :
    ((g : Matrix (Fin 2) (Fin 2) F) *ᵥ vector r) 0 ≠ 0 ∨
      ((g : Matrix (Fin 2) (Fin 2) F) *ᵥ vector r) 1 ≠ 0 := by
  have injective := Matrix.mulVec_injective_of_isUnit g.isUnit
  by_contra failure
  push Not at failure
  apply vector_nonzero r
  apply injective
  ext i
  fin_cases i
  · simpa using failure.1
  · simpa using failure.2

noncomputable def action (g : GL (Fin 2) F) (r : Option F) : Option F :=
  coordinate (((g : Matrix (Fin 2) (Fin 2) F) *ᵥ vector r) 0)
    (((g : Matrix (Fin 2) (Fin 2) F) *ᵥ vector r) 1)

theorem action_one (r : Option F) : action 1 r = r := by
  simpa [action,vector] using coordinate_representative r

theorem action_mul (g h : GL (Fin 2) F) (r : Option F) :
    action (g*h) r = action g (action h r) := by
  obtain ⟨t,nonzero,first,second⟩ := normalize
    (((h : Matrix (Fin 2) (Fin 2) F) *ᵥ vector r) 0)
    (((h : Matrix (Fin 2) (Fin 2) F) *ᵥ vector r) 1) (image_nonzero h r)
  have normalized : (h : Matrix (Fin 2) (Fin 2) F) *ᵥ vector r = t • vector (action h r) := by
    ext i
    fin_cases i
    · simpa [vector,action] using first
    · simpa [vector,action] using second
  calc
    action (g*h) r = coordinate
        (((g : Matrix (Fin 2) (Fin 2) F) *ᵥ ((h : Matrix (Fin 2) (Fin 2) F) *ᵥ vector r)) 0)
        (((g : Matrix (Fin 2) (Fin 2) F) *ᵥ ((h : Matrix (Fin 2) (Fin 2) F) *ᵥ vector r)) 1) := by
      simp only [action,Units.val_mul,Matrix.mulVec_mulVec]
    _ = coordinate
        (t * (((g : Matrix (Fin 2) (Fin 2) F) *ᵥ vector (action h r)) 0))
        (t * (((g : Matrix (Fin 2) (Fin 2) F) *ᵥ vector (action h r)) 1)) := by
      rw [normalized,Matrix.mulVec_smul]
      rfl
    _ = action g (action h r) := coordinate_scale _ _ t nonzero

noncomputable def permutation (g : GL (Fin 2) F) : Equiv.Perm (Option F) where
  toFun := action g
  invFun := action g⁻¹
  left_inv r := by rw [← action_mul,inv_mul_cancel,action_one]
  right_inv r := by rw [← action_mul,mul_inv_cancel,action_one]

@[simp] theorem permutation_apply (g : GL (Fin 2) F) (r : Option F) :
    permutation g r = action g r := rfl

noncomputable def permutationHom : GL (Fin 2) F →* Equiv.Perm (Option F) where
  toFun := permutation
  map_one' := by apply Equiv.ext; intro r; exact action_one r
  map_mul' g h := by apply Equiv.ext; intro r; exact action_mul g h r

theorem source_power_image (g : GL (Fin 2) F) (n : Nat) (r : Option F) :
    permutationHom (g^n) r = SEAAtkinProjectiveCoordinate.powerImage
      (g 0 0) (g 0 1) (g 1 0) (g 1 1) n r := by
  have entries : SEAAtkinCompanion.matrix (g 0 0) (g 0 1) (g 1 0) (g 1 1) =
      (g : Matrix (Fin 2) (Fin 2) F) := by
    ext i j
    fin_cases i <;> fin_cases j <;> rfl
  simp only [permutationHom,MonoidHom.coe_mk,OneHom.coe_mk,permutation_apply,
    action,Units.val_pow_eq_pow_val,SEAAtkinProjectiveCoordinate.powerImage,entries,vector]

noncomputable def ofEntries (a b c d : F) (nonzero : a*d-b*c ≠ 0) : GL (Fin 2) F :=
  GeneralLinearGroup.mkOfDetNeZero !![a,b;c,d] (by simpa [Matrix.det_fin_two] using nonzero)

noncomputable def upper (t : F) : GL (Fin 2) F := ofEntries 1 t 0 1 (by simp)
noncomputable def lower (t : F) : GL (Fin 2) F := ofEntries 1 0 t 1 (by simp)
noncomputable def diagonal (a d : F) (ha : a ≠ 0) (hd : d ≠ 0) : GL (Fin 2) F :=
  ofEntries a 0 0 d (by simpa using mul_ne_zero ha hd)

theorem upper_add (s t : F) : upper (s+t) = upper s * upper t := by
  apply Units.ext
  ext i j
  fin_cases i <;> fin_cases j <;>
    simp [upper,ofEntries,Matrix.mul_apply,Fin.sum_univ_two]
  all_goals ring

theorem lower_add (s t : F) : lower (s+t) = lower s * lower t := by
  apply Units.ext
  ext i j
  fin_cases i <;> fin_cases j <;>
    simp [lower,ofEntries,Matrix.mul_apply,Fin.sum_univ_two]

@[simp] theorem upper_zero : upper (0 : F) = 1 := by
  apply Units.ext
  ext i j
  fin_cases i <;> fin_cases j <;> simp [upper,ofEntries]

@[simp] theorem lower_zero : lower (0 : F) = 1 := by
  apply Units.ext
  ext i j
  fin_cases i <;> fin_cases j <;> simp [lower,ofEntries]

theorem upper_pow (t : F) (n : Nat) : (upper t)^n = upper (n • t) := by
  induction n with
  | zero => simp
  | succ n ih => rw [pow_succ,ih,succ_nsmul,upper_add]

theorem lower_pow (t : F) (n : Nat) : (lower t)^n = lower (n • t) := by
  induction n with
  | zero => simp
  | succ n ih => rw [pow_succ,ih,succ_nsmul,lower_add]

theorem diagonal_none (a d : F) (ha : a ≠ 0) (hd : d ≠ 0) :
    permutation (diagonal a d ha hd) none = none := by
  simp [permutation,action,vector,diagonal,ofEntries,representative,coordinate,
    Matrix.mulVec,dotProduct,Fin.sum_univ_two]

theorem diagonal_some (a d r : F) (ha : a ≠ 0) (hd : d ≠ 0) :
    permutation (diagonal a d ha hd) (some r) = some ((a/d)*r) := by
  simp [permutation,action,vector,diagonal,ofEntries,representative,coordinate,
    Matrix.mulVec,dotProduct,Fin.sum_univ_two,hd,div_eq_mul_inv,mul_comm,mul_left_comm,mul_assoc]

noncomputable def rotate : GL (Fin 2) F := upper (-1) * lower 1 * upper (-1)

theorem rotate_entries : (rotate (F := F) : Matrix (Fin 2) (Fin 2) F) = !![0,-1;1,0] := by
  ext i j
  fin_cases i <;> fin_cases j <;>
    simp [rotate,upper,lower,ofEntries,Matrix.mul_apply,Fin.sum_univ_two]

theorem rotate_det : (rotate (F := F) : Matrix (Fin 2) (Fin 2) F).det = 1 := by
  rw [rotate_entries]
  simp [Matrix.det_fin_two]

theorem gaussian (g : GL (Fin 2) F) (pivot : g 0 0 ≠ 0) :
    g = lower (g 1 0/g 0 0) *
      diagonal (g 0 0) ((g : Matrix (Fin 2) (Fin 2) F).det/g 0 0) pivot
        (div_ne_zero (GeneralLinearGroup.det_ne_zero g) pivot) * upper (g 0 1/g 0 0) := by
  apply Units.ext
  ext i j
  fin_cases i <;> fin_cases j <;>
    simp [upper,lower,diagonal,ofEntries,Matrix.mul_apply,Fin.sum_univ_two,Matrix.det_fin_two]
  all_goals field_simp [pivot]
  all_goals ring

theorem zero_pivot_rotation (g : GL (Fin 2) F) (pivot : g 0 0 = 0) :
    (rotate (F := F)*g) 0 0 ≠ 0 := by
  have cNonzero : g 1 0 ≠ 0 := by
    intro zero
    apply GeneralLinearGroup.det_ne_zero g
    simp [Matrix.det_fin_two,pivot,zero]
  simpa [Units.val_mul,rotate_entries,Matrix.mul_apply,Fin.sum_univ_two]
    using neg_ne_zero.mpr cNonzero

end Cryptopals.ProjectiveMatrixAction
