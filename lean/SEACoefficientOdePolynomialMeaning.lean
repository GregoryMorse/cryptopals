import SEACoefficientOdeLoopMeaning
import SEACoefficientOdeStructure
import SEAWeierstrassConvolution59

set_option autoImplicit false
set_option Elab.async false

/-! The actual returned ODE coefficients equal the direct quadratic
recurrence and, at the allowed characteristic, the formal Weierstrass
coefficients. The array invariant is derived from execution, not assumed. -/
namespace Cryptopals.SEACoefficientOdePolynomialMeaning

open SEACoefficientOdeLoopWork SEACoefficientOdeStructure

attribute [local irreducible] run

theorem values_coefficient (precision : Nat) (state : Frame) (k : Nat) (within : k ≤ precision) :
    (values precision state).getD k 0=coefficient state k := by
  rw [List.getD_eq_getElem _ _ (by rw [values_length]; omega)]
  exact List.getElem_ofFn _

theorem returned_coefficient (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (bound : 2*precision+3<p) (answer : Frame)
    (returned : (run csharp p a b precision).value=some answer) (k : Nat) (within : k ≤ precision) :
    (coefficient answer k : ZMod p)=SEAWeierstrassConvolution59.directCoefficient (a : ZMod p) (b : ZMod p) k := by
  by_cases zero : k=0
  · subst k
    simp [coefficient,SEAWeierstrassConvolution59.directCoefficient]
  · rw [coefficient,ite_eq_right zero]
    have unit := (SEACoefficientOdeLoopMeaning.returned_run_refines csharp p a b precision answer returned).1 (k+1)
    have paper := SEAWeierstrassConvolution59.prime_extension_direct_and_ode p (precision+1)
      (F:=ZMod p) (by omega) (by omega) (a : ZMod p) (b : ZMod p) k (by omega)
    simp only [Nat.add_sub_cancel] at paper
    exact unit.trans paper.symm

theorem returned_values_field (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (bound : 2*precision+3<p) (answer : Frame)
    (returned : (run csharp p a b precision).value=some answer) (k : Nat) (within : k ≤ precision) :
    ((values precision answer).getD k 0 : ZMod p)=
      SEAWeierstrassConvolution59.directCoefficient (a : ZMod p) (b : ZMod p) k := by
  rw [values_coefficient precision answer k within]
  exact returned_coefficient csharp p precision a b bound answer returned k within

theorem returned_actual_unit (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (positive : 0<degree) (bound : 2*degree+1<p) (a b : Int) (answer : Frame)
    (returned : (run csharp p a b (degree-1)).value=some answer) (n : Nat) (within : n ≤ degree) :
    (answer.unit n : ZMod p)=PowerSeries.coeff n
      (SEAElkiesActualWpUnit.actualWpUnit (a : ZMod p) (b : ZMod p) (2*degree+1) (by omega)) :=
  ((SEACoefficientOdeLoopMeaning.returned_run_refines csharp p a b (degree-1) answer returned).1 n).trans
    (SEAElkiesOdeArrayModel.accepted_host_rows_match_actual p degree positive bound (a : ZMod p) (b : ZMod p) n within)

theorem returned_wp_unit (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (positive : 0<degree) (bound : 2*degree+1<p) (a b : Int) (answer : Frame)
    (returned : (run csharp p a b (degree-1)).value=some answer) (n : Nat) (within : n ≤ degree) :
    (answer.unit n : ZMod p)=SEAElkiesKernelSeriesExtraction.wpUnit
      (SEAElkiesWpHostBridge.actualSourceCoefficients (a : ZMod p) (b : ZMod p) (2*degree+1) (by omega)) n :=
  ((SEACoefficientOdeLoopMeaning.returned_run_refines csharp p a b (degree-1) answer returned).1 n).trans
    (SEAElkiesOdeArrayModel.accepted_host_rows_match_wp_unit p degree positive bound (a : ZMod p) (b : ZMod p) n within)

end Cryptopals.SEACoefficientOdePolynomialMeaning
