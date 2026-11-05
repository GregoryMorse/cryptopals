import SEAFieldScalarWork

set_option autoImplicit false
set_option Elab.async false

/-! Exact source order of the two special-j exclusions. Python prepares
the tuple's 1728 remainder eagerly, even when j=0. C# skips that remainder
on its first successful zero comparison. Both return the same field domain.
The complete bound uses only the original field and j bit envelopes. -/
namespace Cryptopals.SEAElkiesParentSpecialJWork

open SchoofCrtStepWork

structure Report where
  accepted : Bool
  work : Nat

def compute (csharp : Bool) (p : Nat) (j : Int) : Report :=
  if csharp then
    if j=0 then ⟨false,charge j 0+2⟩ else
      ⟨decide (j≠1728%(p : Int)),charge j 0+charge 1728 p+charge j (1728%(p : Int))+8⟩
  else
    if j=0 then ⟨false,charge 1728 p+charge j 0+5⟩ else
      ⟨decide (j≠1728%(p : Int)),charge 1728 p+charge j 0+charge j (1728%(p : Int))+8⟩

def bits (p inputBits : Nat) : Nat := p.size+inputBits+12
def budget (p inputBits : Nat) : Nat := 3*(2*bits p inputBits+1)^2+8

theorem literal_remainder_host_agreement (p : Nat) : (1728 : Int).tmod p=1728%(p : Int) :=
  Int.tmod_eq_emod_of_nonneg (by decide)

theorem accepted_iff (csharp : Bool) (p : Nat) (j : Int) :
    (compute csharp p j).accepted=true ↔ j≠0 ∧ j≠1728%(p : Int) := by
  cases csharp <;> unfold compute <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;>
    split_ifs <;> simp_all

theorem host_value_agreement (p : Nat) (j : Int) :
    (compute false p j).accepted=(compute true p j).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [accepted_iff,accepted_iff]

theorem csharp_zero_prefix (p : Nat) : compute true p 0=⟨false,charge 0 0+2⟩ := by
  simp only [compute,ite_true]

theorem python_zero_prefix (p : Nat) : compute false p 0=⟨false,charge 1728 p+charge 0 0+5⟩ := by
  simp only [compute,Bool.false_eq_true,ite_false,ite_true]

theorem complete_cost (csharp : Bool) (p inputBits : Nat) (positive : 0 < p) (j : Int)
    (bounded : j.natAbs.size ≤ inputBits) : (compute csharp p j).work ≤ budget p inputBits := by
  have modulus : (p : Int).natAbs.size ≤ bits p inputBits := by simp only [Int.natAbs_natCast]; unfold bits; omega
  have value : j.natAbs.size ≤ bits p inputBits := by unfold bits; omega
  have literal : (1728 : Int).natAbs.size ≤ bits p inputBits := by change 11 ≤ bits p inputBits; unfold bits; omega
  have canonical : 0 ≤ 1728%(p : Int) ∧ 1728%(p : Int) < (p : Int) :=
    ⟨Int.emod_nonneg _ (by omega),Int.emod_lt_of_pos _ (by omega)⟩
  have remainder := canonical_bits _ p p.size canonical (Nat.le_refl _)
  have reduction := charge_bound 1728 p (bits p inputBits) literal modulus
  have first := charge_bound j 0 (bits p inputBits) value (by simp)
  have second := charge_bound j (1728%(p : Int)) (bits p inputBits) value (remainder.trans (by unfold bits; omega))
  cases csharp <;> unfold compute <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;>
    split_ifs <;> dsimp only <;> unfold budget <;> omega

theorem accepted_field_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (canonical : 0 ≤ j ∧ j < (p : Int)) :
    (compute csharp p j).accepted=true ↔ (j : ZMod p)≠0 ∧ (j : ZMod p)≠1728 := by
  have reduced : j%(p : Int)=j := Int.emod_eq_of_lt canonical.1 canonical.2
  have zero : (j : ZMod p)=0 ↔ j=0 := by
    simpa only [Int.cast_zero,reduced,Int.zero_emod] using ZMod.intCast_eq_intCast_iff' j 0 p
  have special : (j : ZMod p)=1728 ↔ j=1728%(p : Int) := by
    simpa only [Int.cast_ofNat,reduced] using ZMod.intCast_eq_intCast_iff' j 1728 p
  rw [accepted_iff]
  simp only [ne_eq,zero,special]

end Cryptopals.SEAElkiesParentSpecialJWork
