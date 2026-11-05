import SEAElkiesRootDiscriminantWork
import SEAFieldInverseWork

set_option autoImplicit false
set_option Elab.async false

/-! One source sign candidate. Each call executes its own manual inverse
of two, after forming -b+sign*r, and reduces only after the final product.
The rejected-inverse prefix and raw signed operands are retained. -/
namespace Cryptopals.SEAElkiesRootCandidateWork

open SchoofCrtStepWork SEAFieldScalarWork SEAElkiesRootDiscriminantWork

def sign (negative : Bool) : Int := if negative then -1 else 1

def numerator (negative : Bool) (linear : Int) (root : Nat) : Int := -linear+sign negative*root

def prefixCost (negative : Bool) (linear : Int) (root : Nat) : Nat :=
  charge linear 0+charge (sign negative) root+charge (-linear) (sign negative*root)+6

structure Report where
  value : Option Int
  work : Nat

def compute (csharp : Bool) (p : Nat) (negative : Bool) (linear : Int) (root : Nat) : Report :=
  let inverse := SEAFieldInverseWork.compute csharp p 2
  match inverse.value with
  | none => ⟨none,prefixCost negative linear root+inverse.work+1⟩
  | some reciprocal =>
      let raw := numerator negative linear root*reciprocal
      ⟨some (normalize csharp p raw),prefixCost negative linear root+inverse.work+
        charge (numerator negative linear root) reciprocal+normalizeCost csharp p raw+4⟩

def budget (p : Nat) : Nat :=
  4*unitBudget p+SEAFieldInverseWork.budget p 2+normalizeBudget p (rawBits p)+10

theorem signed_root_bits (p : Nat) (negative : Bool) (root : Nat) (bounded : root<p) :
    (sign negative*root).natAbs.size≤p.size := by
  have bits := Nat.size_le_size bounded.le
  cases negative <;> simpa only [sign,ite_true,Bool.false_eq_true,ite_false,Int.neg_one_mul,
    _root_.one_mul,Int.natAbs_neg,Int.natAbs_natCast] using bits

theorem numerator_bits (p : Nat) (negative : Bool) (linear : Int) (root : Nat)
    (hb : linear.natAbs.size≤p.size) (hr : root<p) :
    (numerator negative linear root).natAbs.size≤p.size+1 :=
  sum_bits (-linear) (sign negative*root) p.size (by simpa only [Int.natAbs_neg] using hb)
    (signed_root_bits p negative root hr)

theorem prefix_cost (p : Nat) (negative : Bool) (linear : Int) (root : Nat)
    (hb : linear.natAbs.size≤p.size) (hr : root<p) :
    prefixCost negative linear root≤3*unitBudget p+6 := by
  have hlinear : linear.natAbs.size≤rawBits p := hb.trans (by unfold rawBits; omega)
  have hnegative : (-linear).natAbs.size≤rawBits p := by simpa only [Int.natAbs_neg] using hlinear
  have hroot : (root : Int).natAbs.size≤rawBits p := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size hr.le).trans (by unfold rawBits; omega : p.size≤rawBits p)
  have hsign : (sign negative).natAbs.size≤rawBits p := by
    cases negative <;> change 1≤rawBits p <;> unfold rawBits <;> omega
  have hsigned := (signed_root_bits p negative root hr).trans (by unfold rawBits; omega : p.size≤rawBits p)
  have a := charge_bound linear 0 (rawBits p) hlinear (by simp)
  have b := charge_bound (sign negative) root (rawBits p) hsign hroot
  have c := charge_bound (-linear) (sign negative*root) (rawBits p) hnegative hsigned
  unfold prefixCost unitBudget
  omega

attribute [local irreducible] SEAFieldInverseWork.compute

theorem complete_cost (csharp : Bool) (p : Nat) (positive : 0<p) (negative : Bool) (linear : Int) (root : Nat)
    (hb : linear.natAbs.size≤p.size) (hr : root<p) : (compute csharp p negative linear root).work≤budget p := by
  have prefixWork := prefix_cost p negative linear root hb hr
  have inverse := SEAFieldInverseWork.complete_cost csharp p 2 2 (by decide)
  unfold compute
  dsimp only
  cases found : (SEAFieldInverseWork.compute csharp p 2).value with
  | none => dsimp only; unfold budget; omega
  | some reciprocal =>
      have rb := SEAFieldInverseWork.returned_bits csharp p 2 reciprocal found
      have nb := numerator_bits p negative linear root hb hr
      have product := signed_product_bits _ reciprocal (p.size+1) p.size nb rb
      have normalized := normalize_complete_cost csharp p (rawBits p) positive
        (numerator negative linear root*reciprocal) (by unfold rawBits; omega)
      have multiplication := charge_bound (numerator negative linear root) reciprocal (rawBits p)
        (nb.trans (by unfold rawBits; omega)) (rb.trans (by unfold rawBits; omega))
      change charge (numerator negative linear root) reciprocal≤unitBudget p at multiplication
      dsimp only
      unfold budget
      omega

theorem returned_inputs (csharp : Bool) (p : Nat) (negative : Bool) (linear : Int) (root : Nat) (value : Int)
    (returned : (compute csharp p negative linear root).value=some value) :
    ∃ reciprocal,(SEAFieldInverseWork.compute csharp p 2).value=some reciprocal ∧
      value=normalize csharp p (numerator negative linear root*reciprocal) := by
  unfold compute at returned
  dsimp only at returned
  cases found : (SEAFieldInverseWork.compute csharp p 2).value with
  | none => rw [found] at returned; cases returned
  | some reciprocal =>
      rw [found] at returned
      exact ⟨reciprocal,rfl,(Option.some.inj returned).symm⟩

theorem returned_canonical (csharp : Bool) (p : Nat) (positive : 0<p)
    (negative : Bool) (linear : Int) (root : Nat) (value : Int)
    (returned : (compute csharp p negative linear root).value=some value) : 0≤value ∧ value<p := by
  obtain ⟨reciprocal,_,actual⟩ := returned_inputs csharp p negative linear root value returned
  rw [actual]
  exact normalize_canonical csharp p positive _

theorem returned_field (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (negative : Bool) (linear : Int) (root : Nat) (value : Int)
    (returned : (compute csharp p negative linear root).value=some value) :
    (value : ZMod p)=(-(linear : ZMod p)+(sign negative : ZMod p)*(root : ZMod p))/2 := by
  obtain ⟨reciprocal,inverse,actual⟩ := returned_inputs csharp p negative linear root value returned
  rw [actual,normalize_field csharp p (Fact.out : Nat.Prime p).pos]
  simp only [numerator,Int.cast_mul,Int.cast_add,Int.cast_neg,Int.cast_natCast]
  rw [SEAFieldInverseWork.returned_field_inverse csharp p 2 reciprocal inverse]
  simp only [Int.cast_ofNat,div_eq_mul_inv]

theorem two_nonzero (p : Nat) [Fact (Nat.Prime p)] (large : 2<p) : (2 : ZMod p)≠0 := by
  intro zero
  have divides := (ZMod.natCast_eq_zero_iff 2 p).mp zero
  have lower := Nat.le_of_dvd (by decide : 0<2) divides
  omega

theorem prime_succeeds (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (negative : Bool) (linear : Int) (root : Nat) : ∃ value,(compute csharp p negative linear root).value=some value := by
  obtain ⟨reciprocal,found,_⟩ := SEAFieldInverseWork.prime_success csharp p 2
    (by simpa only [Int.cast_ofNat] using two_nonzero p large)
  unfold compute
  dsimp only
  rw [found]
  exact ⟨_,rfl⟩

theorem host_agreement (p : Nat) (positive : 0<p) (negative : Bool) (linear : Int) (root : Nat) :
    (compute false p negative linear root).value=(compute true p negative linear root).value := by
  unfold compute
  dsimp only
  rw [SEAFieldInverseWork.host_agreement p 2]
  cases (SEAFieldInverseWork.compute true p 2).value with
  | none => rfl
  | some reciprocal =>
      dsimp only
      rw [normalization_host_agreement p positive]

end Cryptopals.SEAElkiesRootCandidateWork
