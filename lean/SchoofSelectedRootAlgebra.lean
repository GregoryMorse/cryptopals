import SchoofProperSplitWork

set_option autoImplicit false

/-! Selected-root identities in a reducible monic quotient. A computed
inverse of v and zero quadratic norm imply the curve equation directly
in the quotient ring. No irreducibility or distribution premise is used. -/
namespace Cryptopals.SchoofSelectedRootAlgebra

open Polynomial

theorem selected_square {R : Type*} [CommRing R] (u v f inverse : R)
    (norm : u^2-v^2*f=0) (unit : v*inverse=1) : (-u*inverse)^2=f := by
  calc
    (-u*inverse)^2=u^2*inverse^2 := by ring
    _ = (v^2*f)*inverse^2 := by rw [sub_eq_zero.mp norm]
    _ = f*(v*inverse)^2 := by ring
    _ = f := by rw [unit]; ring

theorem selected_zero {R : Type*} [CommRing R] (u v inverse : R) (unit : v*inverse=1) :
    u+v*(-u*inverse)=0 := by
  calc
    u+v*(-u*inverse)=u-u*(v*inverse) := by ring
    _ = 0 := by rw [unit]; ring

theorem opposite_distinct {R : Type*} [CommRing R] (root f inverse : R)
    (two : (2 : R)≠0) (curve : root^2=f) (unit : f*inverse=1) : root≠-root := by
  intro equal
  have twice : (2 : R)*root=0 := by
    calc
      (2 : R)*root=root+root := by ring
      _ = root+ -root := congrArg (root+·) equal
      _ = 0 := add_neg_cancel root
  have product : (2 : R)*f=0 := by
    calc
      (2 : R)*f=((2 : R)*root)*root := by rw [← curve]; ring
      _ = 0 := by rw [twice]; ring
  apply two
  calc
    (2 : R)=(2 : R)*(f*inverse) := by rw [unit]; ring
    _ = ((2 : R)*f)*inverse := by ring
    _ = 0 := by rw [product]; ring

variable {F : Type*} [Field F]

theorem remainder_residue (modulus value : Polynomial F) :
    AdjoinRoot.mk modulus (value%ₘmodulus)=AdjoinRoot.mk modulus value := by
  apply AdjoinRoot.mk_eq_mk.mpr
  rw [modByMonic_eq_sub_mul_div]
  refine ⟨-(value/ₘmodulus),?_⟩
  ring

noncomputable def selected (modulus u inverse : Polynomial F) : Polynomial F := (-u*inverse)%ₘmodulus

theorem selected_residue (modulus u inverse : Polynomial F) :
    AdjoinRoot.mk modulus (selected modulus u inverse)=
      -AdjoinRoot.mk modulus u*AdjoinRoot.mk modulus inverse := by
  rw [selected,remainder_residue,map_mul,map_neg]

theorem inverse_residue (modulus value inverse quotient : Polynomial F)
    (certificate : value*inverse=modulus*quotient+1) :
    AdjoinRoot.mk modulus value*AdjoinRoot.mk modulus inverse=1 := by
  have mapped := congrArg (AdjoinRoot.mk modulus) certificate
  simpa only [map_mul,map_add,map_one,AdjoinRoot.mk_self,zero_mul,zero_add] using mapped

theorem norm_residue (modulus u v f : Polynomial F)
    (zero : (u^2-v^2*f)%ₘmodulus=0) :
    AdjoinRoot.mk modulus u^2-AdjoinRoot.mk modulus v^2*AdjoinRoot.mk modulus f=0 := by
  have mapped := congrArg (AdjoinRoot.mk modulus) zero
  rw [remainder_residue] at mapped
  simpa only [map_sub,map_pow,map_mul,map_zero] using mapped

theorem selected_curve (modulus u v f inverse quotient : Polynomial F)
    (monic : modulus.Monic) (zero : (u^2-v^2*f)%ₘmodulus=0)
    (certificate : v*inverse=modulus*quotient+1) :
    (selected modulus u inverse)^2%ₘmodulus=f%ₘmodulus := by
  have square := selected_square (AdjoinRoot.mk modulus u) (AdjoinRoot.mk modulus v)
    (AdjoinRoot.mk modulus f) (AdjoinRoot.mk modulus inverse)
    (norm_residue modulus u v f zero) (inverse_residue modulus v inverse quotient certificate)
  have equal : AdjoinRoot.mk modulus ((selected modulus u inverse)^2)=AdjoinRoot.mk modulus f := by
    rw [map_pow,selected_residue]
    exact square
  have remainder := (modByMonic_eq_zero_iff_dvd monic).mpr (AdjoinRoot.mk_eq_mk.mp equal)
  rw [sub_modByMonic] at remainder
  exact sub_eq_zero.mp remainder

theorem opposite_curve (modulus u v f inverse quotient : Polynomial F)
    (monic : modulus.Monic) (zero : (u^2-v^2*f)%ₘmodulus=0)
    (certificate : v*inverse=modulus*quotient+1) :
    (-selected modulus u inverse)^2%ₘmodulus=f%ₘmodulus := by
  rw [neg_sq]
  exact selected_curve modulus u v f inverse quotient monic zero certificate

theorem two_residue_nonzero (modulus : Polynomial F) (monic : modulus.Monic)
    (positive : 0<modulus.natDegree) (two : (2 : F)≠0) : (2 : AdjoinRoot modulus)≠0 := by
  have nonzero := AdjoinRoot.mk_ne_zero_of_natDegree_lt monic (Polynomial.C_ne_zero.mpr two)
    (by simpa only [natDegree_C] using positive)
  simpa only [map_ofNat] using nonzero

theorem selected_distinct (modulus u v f inverse quotient inverseF quotientF : Polynomial F)
    (monic : modulus.Monic) (positive : 0<modulus.natDegree) (two : (2 : F)≠0)
    (zero : (u^2-v^2*f)%ₘmodulus=0)
    (certificate : v*inverse=modulus*quotient+1)
    (cubic : f*inverseF=modulus*quotientF+1) :
    AdjoinRoot.mk modulus (selected modulus u inverse)≠-AdjoinRoot.mk modulus (selected modulus u inverse) := by
  rw [selected_residue]
  exact opposite_distinct _ _ _ (two_residue_nonzero modulus monic positive two)
    (selected_square _ _ _ _ (norm_residue modulus u v f zero) (inverse_residue modulus v inverse quotient certificate))
    (inverse_residue modulus f inverseF quotientF cubic)

end Cryptopals.SchoofSelectedRootAlgebra
