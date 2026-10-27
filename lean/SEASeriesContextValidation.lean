import SEASeriesReductionWork

set_option autoImplicit false

/-! Signed coefficient-modulus validation at the public series boundary.
The inner `none` selects integers; the outer `none` rejects a modulus below
two. Rejection happens before denominator or series work. -/
namespace Cryptopals.SEASeriesContextValidation

open SchoofCrtStepWork

def prepare : Option Int → Option (Option Nat)
  | none => some none
  | some p => if 2≤ p then some (some p.toNat) else none

def cost : Option Int → Nat
  | none => 1
  | some p => charge p 2+3

def budget (inputBits : Nat) : Nat := (2*(inputBits+2)+1)^2+3

theorem integer_accepted : prepare none=some none := rfl

theorem modulus_accepted (p : Int) : prepare (some p)=some (some p.toNat) ↔ 2≤ p := by
  by_cases accepted : 2≤ p <;> simp only [prepare,accepted,ite_true,ite_false,reduceCtorEq]

theorem modulus_rejected (p : Int) : prepare (some p)=none ↔ p<2 := by
  change (if 2≤ p then some (some p.toNat) else none)=none ↔ p<2
  by_cases accepted : 2≤ p
  · rw [ite_eq_left accepted]
    constructor
    · intro impossible; cases impossible
    · intro impossible; omega
  · rw [ite_eq_right accepted]
    constructor
    · intro _; omega
    · intro _; rfl

theorem returned_modulus (raw : Option Int) (p : Nat) (returned : prepare raw=some (some p)) :
    2≤ p ∧ raw=some (p : Int) := by
  cases raw with
  | none =>
      have impossible : (none : Option Nat)=some p := Option.some.inj returned
      cases impossible
  | some value =>
      simp only [prepare] at returned
      split at returned
      next accepted =>
        have same : value.toNat=p := by simpa only [Option.some.injEq] using returned
        have cast : (p : Int)=value := by rw [← same,Int.toNat_of_nonneg (by omega)]
        constructor
        · omega
        · exact congrArg some cast.symm
      next _ => contradiction

theorem rejected_iff (raw : Option Int) : prepare raw=none ↔ ∃ p,raw=some p ∧ p<2 := by
  cases raw with
  | none => simp only [prepare,reduceCtorEq,false_and,exists_false]
  | some p =>
      rw [modulus_rejected]
      constructor
      · intro small; exact ⟨p,rfl,small⟩
      · rintro ⟨value,same,small⟩
        have equal : p=value := Option.some.inj same
        simpa only [equal] using small

theorem returned_bits (raw : Option Int) (p inputBits : Nat)
    (bounded : ∀ value,raw=some value → value.natAbs.size≤ inputBits)
    (returned : prepare raw=some (some p)) : p.size≤ inputBits := by
  have representation := (returned_modulus raw p returned).2
  simpa only [Int.natAbs_natCast] using bounded p representation

theorem complete_cost (raw : Option Int) (inputBits : Nat)
    (bounded : ∀ value,raw=some value → value.natAbs.size≤ inputBits) : cost raw≤ budget inputBits := by
  cases raw with
  | none => simp only [cost,budget]; omega
  | some p =>
      have first := charge_bound p 2 (inputBits+2) (by have := bounded p rfl; omega)
        (by
          change Nat.size 2 ≤ inputBits+2
          have two : Nat.size 2=2 := by decide
          omega)
      simp only [cost,budget]
      omega

theorem context_exists (csharp : Bool) (raw : Option Int) (p : Nat)
    (returned : prepare raw=some (some p)) :
    ∃ context : SEASeriesReductionWork.Context,context.csharp=csharp ∧ context.modulus=some p := by
  have valid := (returned_modulus raw p returned).1
  exact ⟨⟨csharp,some p,by intro q same; have : p=q := Option.some.inj same; omega⟩,rfl,rfl⟩

end Cryptopals.SEASeriesContextValidation
