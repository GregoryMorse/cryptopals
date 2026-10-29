import SEACoefficientDirectLoopMeaning
import SEACoefficientOdePolynomialMeaning
import SEACoefficientOdeCompletion

set_option autoImplicit false
set_option Elab.async false

/-! Equality of the actual returned integer arrays, not merely of their
field images. Both routes use canonical representatives; the common
Weierstrass recurrence therefore discharges the actual comparison. -/
namespace Cryptopals.SEACoefficientArrayAgreement

attribute [local irreducible] SEACoefficientDirectLoopWork.compute SEACoefficientOdeLoopWork.run

theorem direct_values_canonical (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (answer : SEACoefficientDirectLoopWork.Cells)
    (returned : (SEACoefficientDirectLoopWork.compute csharp p precision a b).value=some answer)
    (k : Nat) (within : k ≤ precision) :
    0 ≤ (SEACoefficientDirectStructure.values precision answer).getD k 0 ∧
      (SEACoefficientDirectStructure.values precision answer).getD k 0<p := by
  rw [SEACoefficientDirectStructure.values_coefficient precision answer k within]
  exact SEACoefficientDirectLoopWork.returned_canonical csharp p (a.natAbs.size+b.natAbs.size) precision
    (Fact.out : Nat.Prime p).pos a b (by omega) (by omega) answer returned k

theorem ode_values_canonical (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (answer : SEACoefficientOdeLoopWork.Frame)
    (returned : (SEACoefficientOdeLoopWork.run csharp p a b precision).value=some answer)
    (k : Nat) (within : k ≤ precision) :
    0 ≤ (SEACoefficientOdeStructure.values precision answer).getD k 0 ∧
      (SEACoefficientOdeStructure.values precision answer).getD k 0<p := by
  rw [SEACoefficientOdePolynomialMeaning.values_coefficient precision answer k within]
  exact SEACoefficientOdeStructure.coefficient_canonical p (Fact.out : Nat.Prime p).pos answer
    (SEACoefficientOdeStructure.returned_run_canonical csharp p (Fact.out : Nat.Prime p).pos a b precision answer returned) k

theorem returned_arrays_equal (leftCsharp rightCsharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (bound : 2*precision+3<p) (direct : SEACoefficientDirectLoopWork.Cells)
    (ode : SEACoefficientOdeLoopWork.Frame)
    (left : (SEACoefficientDirectLoopWork.compute leftCsharp p precision a b).value=some direct)
    (right : (SEACoefficientOdeLoopWork.run rightCsharp p a b precision).value=some ode) :
    SEACoefficientDirectStructure.values precision direct=SEACoefficientOdeStructure.values precision ode := by
  apply List.ext_getElem (by rw [SEACoefficientDirectStructure.values_length,SEACoefficientOdeStructure.values_length])
  intro k leftRange rightRange
  have within : k ≤ precision := by rw [SEACoefficientDirectStructure.values_length] at leftRange; omega
  have leftField := SEACoefficientDirectLoopMeaning.returned_values_field leftCsharp p precision a b direct left k within
  have rightField := SEACoefficientOdePolynomialMeaning.returned_values_field rightCsharp p precision a b bound ode right k within
  have same := SEAElkiesPartialWork.canonical_int_eq p
    ((SEACoefficientDirectStructure.values precision direct).getD k 0)
    ((SEACoefficientOdeStructure.values precision ode).getD k 0)
    (direct_values_canonical leftCsharp p precision a b direct left k within)
    (ode_values_canonical rightCsharp p precision a b ode right k within)
    (leftField.trans rightField.symm)
  simpa only [List.getD_eq_getElem _ _ leftRange,List.getD_eq_getElem _ _ rightRange] using same

theorem arrays_equal_from_returns (leftCsharp rightCsharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (large : 3<p) (a b : Int) (direct : SEACoefficientDirectLoopWork.Cells)
    (ode : SEACoefficientOdeLoopWork.Frame)
    (left : (SEACoefficientDirectLoopWork.compute leftCsharp p precision a b).value=some direct)
    (right : (SEACoefficientOdeLoopWork.run rightCsharp p a b precision).value=some ode) :
    SEACoefficientDirectStructure.values precision direct=SEACoefficientOdeStructure.values precision ode :=
  returned_arrays_equal leftCsharp rightCsharp p precision a b
    ((SEACoefficientOdeCompletion.run_return_iff_characteristic rightCsharp p precision large a b).mp ⟨ode,right⟩)
    direct ode left right

end Cryptopals.SEACoefficientArrayAgreement
