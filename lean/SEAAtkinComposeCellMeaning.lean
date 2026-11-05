import SEAAtkinComposeCellWork
import SEAAtkinSourceAgreement

set_option autoImplicit false
set_option Elab.async false

/-! The two actually priced cells have one common integer-array meaning.
The raw C# reference expression is used only for semantic equality; its
product normalization and actual divisions remain in the cost model. -/
namespace Cryptopals.SEAAtkinComposeCellMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofModularProductWork SchoofKaratsuba
open SEAAtkinComposeCellWork

theorem singleton_denote (p : Nat) [Fact (Nat.Prime p)] (coefficient : Int) : denote p [coefficient]=C (coefficient : ZMod p) := by
  simp [denote,castCoefficients,fromCoefficients_cons,fromCoefficients_empty]

noncomputable def manual (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int) (coefficient : Int) : List Int :=
  SEAAtkinIntegerCompose.integerReduce p initial (sourceIntegerAdd p (karatsuba accumulator value) [coefficient])

theorem manual_polynomial (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int) (coefficient : Int) :
    denote p (manual p initial accumulator value coefficient)=
      (denote p accumulator*denote p value+C (coefficient : ZMod p)) %ₘ denote p (initial++[1]) := by
  unfold manual denote
  rw [SEAAtkinIntegerCompose.integer_reduce_correct,sourceIntegerAdd_correct,cast_karatsuba_correct]
  change (_+denote p [coefficient]) %ₘ _=_
  rw [singleton_denote]

theorem value_polynomial (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int)
    (coefficient : Int) (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    denote p (step host p initial accumulator value coefficient cache).value=
      (denote p accumulator*denote p value+C (coefficient : ZMod p)) %ₘ denote p (initial++[1]) := by
  have monic := SEAQuotientReductionWork.modulus_monic p initial valid
  cases host
  · let product := SchoofModularProductWork.step false p initial accumulator value cache
    have productCorrect := SchoofModularProductWork.state_reciprocal false p initial accumulator value cache correct
    have added := SchoofModularSumWork.value_polynomial false p initial product.value [coefficient] product.state valid productCorrect
    have multiplied := SchoofModularProductWork.value_polynomial false p initial accumulator value cache valid correct
    change denote p (python p initial accumulator value coefficient cache).value=_
    change denote p (SchoofModularSumWork.step false p initial product.value [coefficient] product.state).value=_
    rw [added,multiplied,singleton_denote]
    apply Polynomial.modByMonic_eq_of_dvd_sub monic
    convert dvd_modByMonic_sub (denote p accumulator*denote p value) (denote p (initial++[1])) using 1
    ring
  · let product := SchoofNewtonCanonicalStep.product true p accumulator value
    let sum := SchoofModularSumWork.input true p product [coefficient]
    have reduced := SEAQuotientReductionWork.value_polynomial true p initial sum cache valid correct
    have added := SchoofModularSumWork.input_polynomial true p product [coefficient]
    have multiplied := SchoofNewtonCanonicalStep.product_denotation true p accumulator value
    change denote p (SEAQuotientReductionWork.execute true p initial sum cache).value=_
    rw [reduced,added,multiplied,singleton_denote]
    exact (Polynomial.modByMonic_eq_mod _ monic).symm

theorem erases (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int)
    (coefficient : Int) (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    (step host p initial accumulator value coefficient cache).value=manual p initial accumulator value coefficient := by
  have polynomial := (value_polynomial host p initial accumulator value coefficient cache valid correct).trans
    (manual_polynomial p initial accumulator value coefficient).symm
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  rw [value_normalized] at arrays
  simpa only [manual,SEAAtkinSourceAgreement.integer_reduce_canonical] using arrays

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (initial accumulator value : List Int) (coefficient : Int)
    (left right : Cache) (valid : Canonical p initial) (leftCorrect : Reciprocal p initial left) (rightCorrect : Reciprocal p initial right) :
    (step false p initial accumulator value coefficient left).value=(step true p initial accumulator value coefficient right).value := by
  rw [erases false p initial accumulator value coefficient left valid leftCorrect,
    erases true p initial accumulator value coefficient right valid rightCorrect]

end Cryptopals.SEAAtkinComposeCellMeaning
