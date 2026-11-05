import SEAAtkinMatrixWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual unreduced trace-square minus four-determinant expression.
Both products and the subtraction are priced before the Legendre helper
normalizes its possibly negative input. -/
namespace Cryptopals.SEAAtkinCandidateDiscriminantWork

open SchoofCrtStepWork

def value (trace determinant : Int) : Int := trace*trace-4*determinant
def cost (trace determinant : Int) : Nat := charge trace trace+charge 4 determinant+charge (trace*trace) (4*determinant)+5
def height (bits : Nat) : Nat := 2*bits+4
def budget (bits : Nat) : Nat := 3*(2*height bits+1)^2+5

theorem raw_bits (bits : Nat) (trace determinant : Int)
    (ht : trace.natAbs.size≤bits) (hd : determinant.natAbs.size≤bits) :
    (value trace determinant).natAbs.size≤height bits := by
  have square := signed_product_bits trace trace bits bits ht ht
  have scaled := signed_product_bits 4 determinant 3 bits (by decide) hd
  have difference := SEAFieldScalarWork.sum_bits (trace*trace) (-(4*determinant)) (2*bits+3)
    (by omega) (by simpa only [Int.natAbs_neg] using (show (4*determinant).natAbs.size≤2*bits+3 by omega))
  simpa only [value,sub_eq_add_neg,height] using difference

theorem complete_cost (bits : Nat) (trace determinant : Int)
    (ht : trace.natAbs.size≤bits) (hd : determinant.natAbs.size≤bits) : cost trace determinant≤budget bits := by
  have square := signed_product_bits trace trace bits bits ht ht
  have scaled := signed_product_bits 4 determinant 3 bits (by decide) hd
  have ht' : trace.natAbs.size≤height bits := by unfold height; omega
  have hd' : determinant.natAbs.size≤height bits := by unfold height; omega
  have four : (4 : Int).natAbs.size≤height bits := by change 3≤height bits; unfold height; omega
  have first := charge_bound trace trace (height bits) ht' ht'
  have second := charge_bound 4 determinant (height bits) four hd'
  have third := charge_bound (trace*trace) (4*determinant) (height bits)
    (by unfold height; omega) (by unfold height; omega)
  unfold cost budget
  omega

theorem field_value (ell : Nat) (trace determinant : Int) :
    (value trace determinant : ZMod ell)=(trace : ZMod ell)^2-4*(determinant : ZMod ell) := by
  simp only [value,Int.cast_sub,Int.cast_mul,Int.cast_ofNat,pow_two]

theorem canonical_input_bits (ell trace : Nat) (determinant : Int)
    (within : trace<ell) (valid : 0≤determinant ∧ determinant<ell) :
    (trace : Int).natAbs.size≤ell.size ∧ determinant.natAbs.size≤ell.size :=
  ⟨by simpa only [Int.natAbs_natCast] using Nat.size_le_size within.le,
    canonical_bits determinant ell ell.size valid (Nat.le_refl _)⟩

end Cryptopals.SEAAtkinCandidateDiscriminantWork
