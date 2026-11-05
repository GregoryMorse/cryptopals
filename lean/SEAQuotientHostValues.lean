import SEAQuotientArithmeticWork

set_option autoImplicit false
set_option Elab.async false

/-! Literal canonical quotient arrays and rejected division results agree
across both host schedules and arbitrary correct retained caches. -/
namespace Cryptopals.SEAQuotientHostValues

open SchoofIntBridge SchoofCanonicalCoefficients SchoofModularProductWork SchoofSignedProductWork SchoofFixedCanonicalArrays

theorem add_agreement (p : Nat) [Fact (Nat.Prime p)] (initial x y : List Int) (left right : Cache)
    (canonical : Canonical p initial) (hl : Reciprocal p initial left) (hr : Reciprocal p initial right) :
    (SEAQuotientSumWork.add false p initial x y left).value=
      (SEAQuotientSumWork.add true p initial x y right).value := by
  have polynomial := (SEAQuotientSumWork.add_polynomial false p initial x y left canonical hl).trans
    (SEAQuotientSumWork.add_polynomial true p initial x y right canonical hr).symm
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  simpa only [SEAQuotientSumWork.add_normalized] using same

theorem sub_agreement (p : Nat) [Fact (Nat.Prime p)] (initial x y : List Int) (left right : Cache)
    (canonical : Canonical p initial) (normalized : normalizeFieldArray p y=y)
    (hl : Reciprocal p initial left) (hr : Reciprocal p initial right) :
    (SEAQuotientSumWork.sub false p initial x y left).value=
      (SEAQuotientSumWork.sub true p initial x y right).value := by
  have polynomial := (SEAQuotientSumWork.sub_polynomial false p initial x y left normalized canonical hl).trans
    (SEAQuotientSumWork.sub_polynomial true p initial x y right normalized canonical hr).symm
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  simpa only [SEAQuotientSumWork.sub_normalized] using same

theorem division_agreement (p : Nat) [Fact (Nat.Prime p)] (initial x y : List Int) (left right : Cache)
    (canonical : Canonical p initial) (positive : 0 < initial.length) (normalized : normalizeFieldArray p y=y)
    (hl : Reciprocal p initial left) (hr : Reciprocal p initial right) :
    (SEAQuotientDivisionWork.step false p initial x y canonical positive normalized left).value=
      (SEAQuotientDivisionWork.step true p initial x y canonical positive normalized right).value := by
  have inverse := SEAQuotientInverseAgreement.host_results_agree p initial y canonical positive normalized left right
  unfold SEAQuotientDivisionWork.step
  dsimp only
  rw [inverse]
  cases found : (SEAQuotientInverseWork.step true p initial y canonical positive normalized right).value with
  | none => rfl
  | some value =>
      exact congrArg some (SEAQuotientProductWork.host_values_agree p initial x value left right canonical hl hr)

end Cryptopals.SEAQuotientHostValues
