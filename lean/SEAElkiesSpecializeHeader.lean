import SchoofCrtStepWork

set_option autoImplicit false
set_option Elab.async false

/-! Both source specializers reject a small target modulus before looking
at coefficient-field metadata. A reduced relation can retain its field or
fail; an integer relation can be specialized in any supported target. -/
namespace Cryptopals.SEAElkiesSpecializeHeader

open SchoofCrtStepWork

structure Report where
  accepted : Bool
  work : Nat

def compute (p : Nat) (modulus : Option Nat) : Report :=
  if p<2 then ⟨false,charge p 2+3⟩ else
    match modulus with
    | none => ⟨true,charge p 2+4⟩
    | some q => ⟨decide (q=p),charge p 2+charge q p+7⟩

def bits (p metadataBits : Nat) : Nat := p.size+metadataBits+3
def budget (p metadataBits : Nat) : Nat := 2*(2*bits p metadataBits+1)^2+7

theorem accepted_iff (p : Nat) (modulus : Option Nat) :
    (compute p modulus).accepted=true ↔ 2 ≤ p ∧ (modulus=none ∨ modulus=some p) := by
  unfold compute
  split_ifs <;> cases modulus <;> simp_all
  · omega
  · intro _
    omega

theorem small_prefix (p : Nat) (modulus : Option Nat) (small : p<2) :
    compute p modulus=⟨false,charge p 2+3⟩ := by
  simp only [compute,ite_eq_left small]

theorem complete_cost (p metadataBits : Nat) (modulus : Option Nat)
    (bounded : ∀ q,modulus=some q → q.size ≤ metadataBits) :
    (compute p modulus).work ≤ budget p metadataBits := by
  have field : (p : Int).natAbs.size ≤ bits p metadataBits := by simp only [Int.natAbs_natCast]; unfold bits; omega
  have literal : (2 : Int).natAbs.size ≤ bits p metadataBits := by change 2 ≤ bits p metadataBits; unfold bits; omega
  have first := charge_bound p 2 (bits p metadataBits) field literal
  unfold compute
  split_ifs
  · dsimp only; unfold budget; omega
  · cases mode : modulus with
    | none => dsimp only; unfold budget; omega
    | some q =>
        have raw : (q : Int).natAbs.size ≤ bits p metadataBits := by
          have within := bounded q mode
          simp only [Int.natAbs_natCast]
          unfold bits
          omega
        have second := charge_bound q p (bits p metadataBits) raw field
        dsimp only
        unfold budget
        omega

theorem generated_accepted (p : Nat) (large : 2 ≤ p) (integerRelation : Bool) :
    (compute p (if integerRelation then none else some p)).accepted=true := by
  apply (accepted_iff p _).mpr
  cases integerRelation <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;> tauto

end Cryptopals.SEAElkiesSpecializeHeader
