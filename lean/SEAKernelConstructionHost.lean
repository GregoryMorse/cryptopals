import SEAKernelConstructionCompletion
import SEAFieldHostKernel59

set_option autoImplicit false
set_option Elab.async false

/-! The complete returned integer array gives the existing host kernel
polynomial. Coefficient-prefix premises are discharged by both actual
checked coefficient calls, rather than a supplied ideal stream. -/
namespace Cryptopals.SEAKernelConstructionHost

open SEAKernelConstructionPrograms SEAKernelConstructionCompletion
open SEAKernelConstructionMeaning SEAElkiesKernelSeriesExtraction

noncomputable def polynomial (p : Nat) (values : List Int) : Polynomial (ZMod p) :=
  ∑ j ∈ Finset.range values.length, Polynomial.monomial j (values.getD j 0 : ZMod p)

theorem polynomial_coefficient (p : Nat) (values : List Int) (j : Nat) :
    (polynomial p values).coeff j=(values.getD j 0 : ZMod p) := by
  classical
  by_cases within : j<values.length
  · simp [polynomial,Polynomial.coeff_monomial,within]
  · simp [polynomial,Polynomial.coeff_monomial,within]

attribute [local irreducible] body compute afterCoefficients
attribute [local irreducible] SEAKernelCoefficientInputs.compute

theorem body_answer (csharp : Bool) (p ell d : Nat) [Fact (Nat.Prime p)]
    (positive : 1 ≤ d) (level : d ≤ ell) (a b targetA targetB coordinateSum : Int)
    (answer : List Int) (returned : (body csharp p ell d a b targetA targetB coordinateSum).value=some answer) :
    Answer p d answer := by
  let bits := a.natAbs.size+b.natAbs.size+targetA.natAbs.size+targetB.natAbs.size+coordinateSum.natAbs.size
  exact (body_bounded csharp p bits ell d positive level a b targetA targetB coordinateSum
    (by dsimp only [bits]; omega) (by dsimp only [bits]; omega) (by dsimp only [bits]; omega)
    (by dsimp only [bits]; omega) (by dsimp only [bits]; omega)).2 answer returned

theorem body_coefficient (csharp : Bool) (p ell d : Nat) [Fact (Nat.Prime p)]
    (positive : 1 ≤ d) (bound : 2*d+1<p) (a b targetA targetB coordinateSum : Int)
    (answer : List Int) (returned : (body csharp p ell d a b targetA targetB coordinateSum).value=some answer)
    (k : Nat) (within : k ≤ d) :
    (answer.getD k 0 : ZMod p)=(SEAFieldHostKernel59.hostKernel d ell
      (a : ZMod p) (b : ZMod p) (targetA : ZMod p) (targetB : ZMod p) (coordinateSum : ZMod p)).coeff k := by
  obtain ⟨source,target,first,second,last⟩ := body_witness csharp p ell d a b targetA targetB coordinateSum answer returned
  rw [after_coefficients_coefficient csharp p ell d positive coordinateSum source target answer last k within,
    SEAFieldHostKernel59.host_kernel_coefficient]
  apply SEAFieldKernelPrefix59.kernel_coefficient_eq_of_inputs_prefix
  · exact fun j inside => SEAKernelCoefficientInputs.returned_host_coefficient csharp p d positive bound a b source first j inside
  · exact fun j _ inside => SEAKernelCoefficientInputs.returned_host_coefficient csharp p d positive bound targetA targetB target second j inside

theorem body_polynomial (csharp : Bool) (p ell d : Nat) [Fact (Nat.Prime p)]
    (positive : 1 ≤ d) (level : d ≤ ell) (bound : 2*d+1<p) (a b targetA targetB coordinateSum : Int)
    (answer : List Int) (returned : (body csharp p ell d a b targetA targetB coordinateSum).value=some answer) :
    polynomial p answer=SEAFieldHostKernel59.hostKernel d ell
      (a : ZMod p) (b : ZMod p) (targetA : ZMod p) (targetB : ZMod p) (coordinateSum : ZMod p) := by
  have shape := (body_answer csharp p ell d positive level a b targetA targetB coordinateSum answer returned).1
  apply Polynomial.ext
  intro k
  rw [polynomial_coefficient]
  by_cases within : k ≤ d
  · exact body_coefficient csharp p ell d positive bound a b targetA targetB coordinateSum answer returned k within
  · rw [List.getD_eq_default (n := k) answer 0 (by omega),Int.cast_zero,SEAFieldHostKernel59.host_kernel_coefficient,
      kernelCoefficient,ite_eq_right within]

theorem returned_answer (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (a b targetA targetB coordinateSum : Int) (answer : List Int)
    (returned : (compute csharp p ell a b targetA targetB coordinateSum).value=some answer) :
    Answer p (degree ell) answer := by
  have done := returned_body csharp p ell a b targetA targetB coordinateSum answer returned
  have conditions := (SEAKernelHeaderWork.accepted_iff csharp p ell).mp done.1
  exact body_answer csharp p ell (degree ell) (SEACoefficientIndices.degree_positive ell conditions.2.1)
    (by unfold degree SEACoefficientIndices.degree; omega) a b targetA targetB coordinateSum answer done.2

theorem returned_polynomial (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (a b targetA targetB coordinateSum : Int) (answer : List Int)
    (returned : (compute csharp p ell a b targetA targetB coordinateSum).value=some answer) :
    polynomial p answer=SEAFieldHostKernel59.hostKernel (degree ell) ell
      (a : ZMod p) (b : ZMod p) (targetA : ZMod p) (targetB : ZMod p) (coordinateSum : ZMod p) := by
  have done := returned_body csharp p ell a b targetA targetB coordinateSum answer returned
  have conditions := (SEAKernelHeaderWork.accepted_iff csharp p ell).mp done.1
  have positive := SEACoefficientIndices.degree_positive ell conditions.2.1
  have level : degree ell ≤ ell := by unfold degree SEACoefficientIndices.degree; omega
  have bound := (body_return_iff_characteristic csharp p ell (degree ell) field positive level a b targetA targetB coordinateSum).mp ⟨answer,done.2⟩
  exact body_polynomial csharp p ell (degree ell) positive level bound a b targetA targetB coordinateSum answer done.2

end Cryptopals.SEAKernelConstructionHost
