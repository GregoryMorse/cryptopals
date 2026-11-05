import SEAFieldScalarWork

set_option autoImplicit false
set_option Elab.async false

/-! The source passes the raw signed discriminant b*b-4*c to the manual
square-root routine. No early field reduction is inserted. The bit bound
therefore includes the products and the unreduced subtraction. -/
namespace Cryptopals.SEAElkiesRootDiscriminantWork

open SchoofCrtStepWork SEAFieldScalarWork

def value (constant linear : Int) : Int := linear*linear-4*constant

def cost (constant linear : Int) : Nat :=
  charge linear linear+charge 4 constant+charge (linear*linear) (4*constant)+5

def rawBits (p : Nat) : Nat := 2*p.size+4

def unitBudget (p : Nat) : Nat := (2*rawBits p+1)^2

def budget (p : Nat) : Nat := 3*unitBudget p+5

theorem product_bounds (p : Nat) (constant linear : Int)
    (hc : constant.natAbs.size≤p.size) (hb : linear.natAbs.size≤p.size) :
    (linear*linear).natAbs.size≤rawBits p ∧ (4*constant).natAbs.size≤rawBits p := by
  have square := signed_product_bits linear linear p.size p.size hb hb
  have scaled := signed_product_bits 4 constant 3 p.size (by decide) hc
  unfold rawBits
  omega

theorem input_bits (p : Nat) (constant linear : Int)
    (hc : constant.natAbs.size≤p.size) (hb : linear.natAbs.size≤p.size) :
    (value constant linear).natAbs.size≤rawBits p := by
  have square := signed_product_bits linear linear p.size p.size hb hb
  have scaled := signed_product_bits 4 constant 3 p.size (by decide) hc
  have negative : (-(4*constant)).natAbs.size≤2*p.size+3 := by
    rw [Int.natAbs_neg]
    omega
  have sum := sum_bits (linear*linear) (-(4*constant)) (2*p.size+3) (by omega) negative
  exact sum

theorem complete_cost (p : Nat) (constant linear : Int)
    (hc : constant.natAbs.size≤p.size) (hb : linear.natAbs.size≤p.size) :
    cost constant linear≤budget p := by
  have hconstant : constant.natAbs.size≤rawBits p := hc.trans (by unfold rawBits; omega)
  have hlinear : linear.natAbs.size≤rawBits p := hb.trans (by unfold rawBits; omega)
  have hfour : (4 : Int).natAbs.size≤rawBits p := by change 3≤rawBits p; unfold rawBits; omega
  have products := product_bounds p constant linear hc hb
  have a := charge_bound linear linear (rawBits p) hlinear hlinear
  have b := charge_bound 4 constant (rawBits p) hfour hconstant
  have c := charge_bound (linear*linear) (4*constant) (rawBits p) products.1 products.2
  unfold cost budget unitBudget
  omega

theorem field_value (p : Nat) (constant linear : Int) :
    (value constant linear : ZMod p)=(linear : ZMod p)^2-4*(constant : ZMod p) := by
  simp only [value,Int.cast_sub,Int.cast_mul,Int.cast_ofNat,pow_two]

end Cryptopals.SEAElkiesRootDiscriminantWork
