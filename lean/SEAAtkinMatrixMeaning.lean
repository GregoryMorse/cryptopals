import SEAAtkinMatrixWork
import SEAAtkinCompanion

set_option autoImplicit false
set_option Elab.async false

/-! Integer cell operations denote true 2x2 matrix multiplication. All
raw signed inputs are supported; canonicality is needed only for literal
integer injectivity and the later host scalar test. -/
namespace Cryptopals.SEAAtkinMatrixMeaning

open SEAAtkinMatrixWork

def denote (p : Nat) (value : Value) : Matrix (Fin 2) (Fin 2) (ZMod p) :=
  SEAAtkinCompanion.matrix (value.a : ZMod p) (value.b : ZMod p) (value.c : ZMod p) (value.d : ZMod p)

theorem cell_field (csharp : Bool) (p : Nat) (positive : 0<p) (a b c d : Int) :
    (cell csharp p a b c d : ZMod p)=(a : ZMod p)*(b : ZMod p)+(c : ZMod p)*(d : ZMod p) := by
  rw [cell,SEAFieldScalarWork.normalize_field csharp p positive]
  simp only [raw,Int.cast_add,Int.cast_mul]

theorem multiplication (csharp : Bool) (p : Nat) (positive : 0<p) (left right : Value) :
    denote p (compute csharp p left right).value=denote p left*denote p right := by
  ext i j
  fin_cases i <;> fin_cases j <;>
    simp [denote,compute,SEAAtkinCompanion.matrix,Matrix.mul_apply,Fin.sum_univ_two,cell_field csharp p positive]

theorem canonical_cast_injective (p : Nat) (left right : Int)
    (hl : 0≤left ∧ left<p) (hr : 0≤right ∧ right<p) (same : (left : ZMod p)=(right : ZMod p)) : left=right := by
  have : NeZero p := ⟨by omega⟩
  have l : ((left.toNat : Nat) : ZMod p)=(left : ZMod p) := by
    simpa only [Int.cast_natCast] using congrArg (fun value : Int => (value : ZMod p)) (Int.toNat_of_nonneg hl.1)
  have r : ((right.toNat : Nat) : ZMod p)=(right : ZMod p) := by
    simpa only [Int.cast_natCast] using congrArg (fun value : Int => (value : ZMod p)) (Int.toNat_of_nonneg hr.1)
  have values := congrArg ZMod.val (l.trans (same.trans r.symm))
  rw [ZMod.val_natCast,ZMod.val_natCast,Nat.mod_eq_of_lt (by omega : left.toNat<p),
    Nat.mod_eq_of_lt (by omega : right.toNat<p)] at values
  omega

theorem canonical_injective (p : Nat) (left right : Value) (hl : Canonical p left) (hr : Canonical p right)
    (same : denote p left=denote p right) : left=right := by
  apply Value.ext
  · exact canonical_cast_injective p left.a right.a hl.1 hr.1 (congrArg (fun m => m 0 0) same)
  · exact canonical_cast_injective p left.b right.b hl.2.1 hr.2.1 (congrArg (fun m => m 0 1) same)
  · exact canonical_cast_injective p left.c right.c hl.2.2.1 hr.2.2.1 (congrArg (fun m => m 1 0) same)
  · exact canonical_cast_injective p left.d right.d hl.2.2.2 hr.2.2.2 (congrArg (fun m => m 1 1) same)

end Cryptopals.SEAAtkinMatrixMeaning
