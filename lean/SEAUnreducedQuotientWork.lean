import SEAFieldInverseWork
import SEAWorkResult

set_option autoImplicit false

/-! An unreduced numerator is multiplied by the actual manual inverse,
then normalized once. Inversion is attempted even for a zero numerator.
Rejected divisions retain the complete inverse work. -/
namespace Cryptopals.SEAUnreducedQuotientWork

open SchoofCrtStepWork SEAFieldScalarWork

def compute (csharp : Bool) (p : Nat) (numerator denominator : Int) : SEAWorkResult.Result Int :=
  let inverse := SEAFieldInverseWork.compute csharp p denominator
  match inverse.value with
  | none => ⟨none,inverse.work+1⟩
  | some value =>
      let intermediate := numerator*value
      ⟨some (normalize csharp p intermediate),
        inverse.work+charge numerator value+normalizeCost csharp p intermediate+4⟩

def budget (p numeratorBits denominatorBits : Nat) : Nat :=
  SEAFieldInverseWork.budget p denominatorBits+(2*(numeratorBits+p.size)+1)^2+
    normalizeBudget p (numeratorBits+p.size)+4

def Canonical (p : Nat) (value : Int) : Prop := 0≤value ∧ value<p

theorem inverse_failure (csharp : Bool) (p : Nat) (numerator denominator : Int)
    (failed : (SEAFieldInverseWork.compute csharp p denominator).value=none) :
    compute csharp p numerator denominator=⟨none,(SEAFieldInverseWork.compute csharp p denominator).work+1⟩ := by
  simp only [compute,failed]

theorem returned_inverse (csharp : Bool) (p : Nat) (numerator denominator answer : Int)
    (returned : (compute csharp p numerator denominator).value=some answer) :
    ∃ inverse, (SEAFieldInverseWork.compute csharp p denominator).value=some inverse ∧
      answer=normalize csharp p (numerator*inverse) := by
  unfold compute at returned
  cases found : (SEAFieldInverseWork.compute csharp p denominator).value with
  | none => simp only [found,reduceCtorEq] at returned
  | some inverse =>
      simp only [found,Option.some.injEq] at returned
      exact ⟨inverse,rfl,returned.symm⟩

theorem complete_cost (csharp : Bool) (p numeratorBits denominatorBits : Nat)
    (numerator denominator : Int) (hn : numerator.natAbs.size≤numeratorBits)
    (hd : denominator.natAbs.size≤denominatorBits) :
    (compute csharp p numerator denominator).work≤budget p numeratorBits denominatorBits := by
  have inverseCost := SEAFieldInverseWork.complete_cost csharp p denominatorBits denominator hd
  unfold compute
  cases found : (SEAFieldInverseWork.compute csharp p denominator).value with
  | none =>
      simp only [found]
      unfold budget
      omega
  | some inverse =>
      have canonical := SEAFieldInverseWork.returned_canonical csharp p denominator inverse found
      have inverseBits := SEAFieldInverseWork.returned_bits csharp p denominator inverse found
      have productBits := signed_product_bits numerator inverse numeratorBits p.size hn inverseBits
      have multiply := charge_bound numerator inverse (numeratorBits+p.size) (hn.trans (by omega)) (inverseBits.trans (by omega))
      have reduction := normalize_complete_cost csharp p (numeratorBits+p.size) (by omega) _ productBits
      simp only [found]
      unfold budget
      omega

theorem returned_canonical (csharp : Bool) (p : Nat) (numerator denominator answer : Int)
    (returned : (compute csharp p numerator denominator).value=some answer) :
    1<p ∧ Canonical p answer := by
  obtain ⟨inverse,found,same⟩ := returned_inverse csharp p numerator denominator answer returned
  have domain := SEAFieldInverseWork.returned_canonical csharp p denominator inverse found
  rw [same]
  exact ⟨domain.1,normalize_canonical csharp p (by omega) _⟩

theorem returned_bits (csharp : Bool) (p : Nat) (numerator denominator answer : Int)
    (returned : (compute csharp p numerator denominator).value=some answer) : answer.natAbs.size≤p.size :=
  canonical_bits answer p p.size (returned_canonical csharp p numerator denominator answer returned).2 (Nat.le_refl _)

theorem complete_bounded (csharp : Bool) (p numeratorBits denominatorBits : Nat)
    (numerator denominator : Int) (hn : numerator.natAbs.size≤numeratorBits)
    (hd : denominator.natAbs.size≤denominatorBits) :
    SEAWorkResult.Bounded (Canonical p) (budget p numeratorBits denominatorBits) (compute csharp p numerator denominator) :=
  ⟨complete_cost csharp p numeratorBits denominatorBits numerator denominator hn hd,
    fun answer returned => (returned_canonical csharp p numerator denominator answer returned).2⟩

theorem success_iff (csharp : Bool) (p : Nat) (numerator denominator : Int) :
    (compute csharp p numerator denominator).value.isSome=true ↔
      1<p ∧ Nat.Coprime (denominator%(p : Int)).toNat p := by
  have same : (compute csharp p numerator denominator).value.isSome=
      (SEAFieldInverseWork.compute csharp p denominator).value.isSome := by
    dsimp only [compute]
    cases (SEAFieldInverseWork.compute csharp p denominator).value <;> rfl
  rw [same,SEAFieldInverseWork.success_iff]

theorem host_agreement (p : Nat) (positive : 0<p) (numerator denominator : Int) :
    (compute false p numerator denominator).value=(compute true p numerator denominator).value := by
  have same := SEAFieldInverseWork.host_agreement p denominator
  dsimp only [compute]
  rw [← same]
  cases found : (SEAFieldInverseWork.compute false p denominator).value with
  | none => rfl
  | some inverse => exact congrArg some (normalization_host_agreement p positive _)

theorem returned_field (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (numerator denominator answer : Int)
    (returned : (compute csharp p numerator denominator).value=some answer) :
    (answer : ZMod p)=(numerator : ZMod p)/(denominator : ZMod p) := by
  obtain ⟨inverse,found,same⟩ := returned_inverse csharp p numerator denominator answer returned
  have meaning := SEAFieldInverseWork.returned_field_inverse csharp p denominator inverse found
  rw [same,normalize_field csharp p (Fact.out : Nat.Prime p).pos]
  simp only [Int.cast_mul,meaning,div_eq_mul_inv]

theorem prime_completion (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (numerator denominator : Int)
    (unit : (denominator : ZMod p)≠0) :
    ∃ answer, (compute csharp p numerator denominator).value=some answer ∧
      (answer : ZMod p)=(numerator : ZMod p)/(denominator : ZMod p) := by
  obtain ⟨inverse,found,_⟩ := SEAFieldInverseWork.prime_success csharp p denominator unit
  let answer := normalize csharp p (numerator*inverse)
  have returned : (compute csharp p numerator denominator).value=some answer := by
    simp only [compute,found,answer]
  exact ⟨answer,returned,returned_field csharp p numerator denominator answer returned⟩

theorem zero_denominator_rejects (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (numerator denominator : Int)
    (zero : (denominator : ZMod p)=0) : (compute csharp p numerator denominator).value=none := by
  have rejected := SEAFieldInverseWork.prime_zero_rejects csharp p denominator zero
  simp only [inverse_failure csharp p numerator denominator rejected]

theorem failed_inverse_work_retained (csharp : Bool) (p : Nat) (numerator denominator : Int) :
    (SEAFieldInverseWork.compute csharp p denominator).work < (compute csharp p numerator denominator).work := by
  dsimp only [compute]
  cases (SEAFieldInverseWork.compute csharp p denominator).value <;> dsimp only <;> omega

end Cryptopals.SEAUnreducedQuotientWork
