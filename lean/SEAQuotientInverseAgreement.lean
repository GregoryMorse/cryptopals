import SEAQuotientInverseWork
import SchoofReferencePowerWork

set_option autoImplicit false

/-! Exact inverse-array uniqueness in the whole quotient, including
repeated factors. Agreement at field-valued roots alone would not suffice
for a nonreduced quotient; the polynomial identity is used in its ring. -/
namespace Cryptopals.SEAQuotientInverseAgreement

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofModularProductWork

theorem certificate_in_quotient (p : Nat) [Fact (Nat.Prime p)]
    (initial value inverse : List Int)
    (certificate : ∃ quotient : Polynomial (ZMod p),
      denote p value*denote p inverse=denote p (initial++[1])*quotient+1) :
    AdjoinRoot.mk (denote p (initial++[1])) (denote p value)*
      AdjoinRoot.mk (denote p (initial++[1])) (denote p inverse)=1 := by
  obtain ⟨quotient,identity⟩ := certificate
  have mapped := congrArg (AdjoinRoot.mk (denote p (initial++[1]))) identity
  simpa only [map_mul,map_add,map_one,AdjoinRoot.mk_self,zero_mul,zero_add] using mapped

theorem reduced_inverse_unique (p : Nat) [Fact (Nat.Prime p)]
    (initial value first second : List Int)
    (firstNormalized : normalizeFieldArray p first=first)
    (secondNormalized : normalizeFieldArray p second=second)
    (firstLength : first.length ≤ initial.length) (secondLength : second.length ≤ initial.length)
    (firstCertificate : ∃ quotient : Polynomial (ZMod p),
      denote p value*denote p first=denote p (initial++[1])*quotient+1)
    (secondCertificate : ∃ quotient : Polynomial (ZMod p),
      denote p value*denote p second=denote p (initial++[1])*quotient+1) : first=second := by
  let parent := denote p (initial++[1])
  let project := AdjoinRoot.mk parent
  have firstLaw := certificate_in_quotient p initial value first firstCertificate
  have secondLaw := certificate_in_quotient p initial value second secondCertificate
  change project (denote p value)*project (denote p first)=1 at firstLaw
  change project (denote p value)*project (denote p second)=1 at secondLaw
  have sameClass : project (denote p first)=project (denote p second) := by
    calc
      _=project (denote p first)*1 := by rw [mul_one]
      _=project (denote p first)*(project (denote p value)*project (denote p second)) := by rw [secondLaw]
      _=(project (denote p value)*project (denote p first))*project (denote p second) := by ring
      _=_ := by rw [firstLaw,one_mul]
  have sameRemainder := Polynomial.mod_eq_of_dvd_sub (AdjoinRoot.mk_eq_mk.mp sameClass)
  change denote p first % denote p (initial++[1])=denote p second % denote p (initial++[1]) at sameRemainder
  rw [SchoofReferencePowerWork.small_fixed p initial first 1 (by simp) firstLength,
    SchoofReferencePowerWork.small_fixed p initial second 1 (by simp) secondLength] at sameRemainder
  have same := normalizeFieldArray_eq_of_polynomial_eq p first second sameRemainder
  simpa only [firstNormalized,secondNormalized] using same

theorem returned_arrays_agree (p : Nat) [Fact (Nat.Prime p)]
    (initial value : List Int) (valid : Canonical p initial) (positive : 0 < initial.length)
    (normalized : normalizeFieldArray p value=value) (leftCache rightCache : Cache)
    (first second : List Int)
    (leftReturned : (SEAQuotientInverseWork.step false p initial value valid positive normalized leftCache).value=some first)
    (rightReturned : (SEAQuotientInverseWork.step true p initial value valid positive normalized rightCache).value=some second) :
    first=second := by
  have leftShape := SEAQuotientInverseWork.returned_shape false p initial value valid positive normalized leftCache first leftReturned
  have rightShape := SEAQuotientInverseWork.returned_shape true p initial value valid positive normalized rightCache second rightReturned
  exact reduced_inverse_unique p initial value first second leftShape.1 rightShape.1 leftShape.2 rightShape.2
    (SEAQuotientInverseWork.returned_certificate false p initial value valid positive normalized leftCache first leftReturned)
    (SEAQuotientInverseWork.returned_certificate true p initial value valid positive normalized rightCache second rightReturned)

theorem host_results_agree (p : Nat) [Fact (Nat.Prime p)]
    (initial value : List Int) (valid : Canonical p initial) (positive : 0 < initial.length)
    (normalized : normalizeFieldArray p value=value) (leftCache rightCache : Cache) :
    (SEAQuotientInverseWork.step false p initial value valid positive normalized leftCache).value=
      (SEAQuotientInverseWork.step true p initial value valid positive normalized rightCache).value := by
  by_cases unit : sourceMonicGcd p value (initial++[1])=[1]
  · have leftSuccess := (SEAQuotientInverseWork.success_iff_gcd_one false p initial value valid positive normalized leftCache).mpr unit
    have rightSuccess := (SEAQuotientInverseWork.success_iff_gcd_one true p initial value valid positive normalized rightCache).mpr unit
    cases leftFound : (SEAQuotientInverseWork.step false p initial value valid positive normalized leftCache).value with
    | none => simp only [leftFound,Option.isSome_none,Bool.false_eq_true] at leftSuccess
    | some first =>
        cases rightFound : (SEAQuotientInverseWork.step true p initial value valid positive normalized rightCache).value with
        | none => simp only [rightFound,Option.isSome_none,Bool.false_eq_true] at rightSuccess
        | some second =>
            exact congrArg some (returned_arrays_agree p initial value valid positive normalized leftCache rightCache
              first second leftFound rightFound)
  · rw [(SEAQuotientInverseWork.rejection_iff false p initial value valid positive normalized leftCache).mpr unit,
      (SEAQuotientInverseWork.rejection_iff true p initial value valid positive normalized rightCache).mpr unit]

end Cryptopals.SEAQuotientInverseAgreement
