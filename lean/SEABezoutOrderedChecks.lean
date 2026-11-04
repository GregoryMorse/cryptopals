import SEABezoutAttemptWork
import SEAKernelGcdMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Both independent external calls in source order. The second call is
skipped after a failed first call. Accepted prepared derivative/cubic
checks have the same precise field predicate as the preceding gcd screens. -/
namespace Cryptopals.SEABezoutOrderedChecks

open Polynomial SchoofIntBridge SchoofTorsionRing SEAKernelGcdRawFinish

structure Report where
  accepted : Bool
  calls : Nat
  cost : Nat

variable (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low first second : List Int)
    (firstCanonical : normalizeFieldArray p first=first) (secondCanonical : normalizeFieldArray p second=second)
    (positive : 0<low.length)

noncomputable def compute : Report :=
  let before := SEABezoutAttemptWork.compute skip p low first firstCanonical positive
  if before.accepted then
    let after := SEABezoutAttemptWork.compute skip p low second secondCanonical positive
    ⟨after.accepted,2,before.cost+after.cost+2⟩
  else ⟨false,1,before.cost+1⟩

def budget (p coefficientBits : Nat) (low first second : List Int) : Nat :=
  SEABezoutAttemptWork.budget p coefficientBits low first+SEABezoutAttemptWork.budget p coefficientBits low second+2

theorem complete_cost (coefficientBits : Nat) (bounded : SEASeriesReductionWork.Bounded (kernel low) coefficientBits) :
    (compute skip p low first second firstCanonical secondCanonical positive).cost ≤ budget p coefficientBits low first second := by
  have before := SEABezoutAttemptWork.complete_cost skip p low first firstCanonical positive coefficientBits bounded
  have after := SEABezoutAttemptWork.complete_cost skip p low second secondCanonical positive coefficientBits bounded
  unfold compute
  dsimp only
  split <;> dsimp only <;> unfold budget <;> omega

theorem accepted_iff_units :
    (compute skip p low first second firstCanonical secondCanonical positive).accepted=true ↔
      sourceMonicGcd p first (kernel low)=[1] ∧ sourceMonicGcd p second (kernel low)=[1] := by
  have before := SEABezoutAttemptWork.accepted_iff_unit skip p low first firstCanonical positive
  have after := SEABezoutAttemptWork.accepted_iff_unit skip p low second secondCanonical positive
  unfold compute
  dsimp only
  split <;> simp_all

theorem calls_count :
    (compute skip p low first second firstCanonical secondCanonical positive).calls=1 ∨
      (compute skip p low first second firstCanonical secondCanonical positive).calls=2 := by
  unfold compute
  dsimp only
  split <;> simp

theorem accepted_uses_both
    (accepted : (compute skip p low first second firstCanonical secondCanonical positive).accepted=true) :
    (compute skip p low first second firstCanonical secondCanonical positive).calls=2 := by
  unfold compute at accepted ⊢
  dsimp only at accepted ⊢
  split_ifs <;> simp_all

theorem failed_first_prefix
    (failed : (SEABezoutAttemptWork.compute skip p low first firstCanonical positive).accepted=false) :
    (compute skip p low first second firstCanonical secondCanonical positive).accepted=false ∧
      (compute skip p low first second firstCanonical secondCanonical positive).calls=1 ∧
      (compute skip p low first second firstCanonical secondCanonical positive).cost=
        (SEABezoutAttemptWork.compute skip p low first firstCanonical positive).cost+1 := by
  simp [compute,failed]

noncomputable def prepared (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (positive : 0<low.length) : Report :=
  let inputs := SEAKernelValidationInputs.compute csharp p a b (kernel low)
  have canonical := SEAKernelValidationInputs.prepared_canonical csharp p (Fact.out : Nat.Prime p).one_lt a b (kernel low)
  compute (!csharp) p low inputs.derivative inputs.cubic canonical.1 canonical.2 positive

theorem prepared_agrees_with_gcd_screens (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (positive : 0<low.length) :
    (prepared csharp p a b low positive).accepted=(SEAKernelGcdScreens.compute csharp p a b low).accepted := by
  have same : (prepared csharp p a b low positive).accepted=true ↔
      (SEAKernelGcdScreens.compute csharp p a b low).accepted=true := by
    unfold prepared
    dsimp only
    rw [accepted_iff_units,sourceMonicGcd_eq_one_iff_gcd_isUnit,sourceMonicGcd_eq_one_iff_gcd_isUnit,
      EuclideanDomain.gcd_isUnit_iff,EuclideanDomain.gcd_isUnit_iff,SEAKernelGcdMeaning.accepted_iff_coprime]
    have inputs := SEAKernelValidationInputs.field_inputs csharp p a b (kernel low)
    rw [inputs.1,inputs.2]
    rfl
  cases before : (prepared csharp p a b low positive).accepted <;>
    cases after : (SEAKernelGcdScreens.compute csharp p a b low).accepted <;> simp_all

end Cryptopals.SEABezoutOrderedChecks
