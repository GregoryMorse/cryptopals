import SEAKernelDerivativeWork
import SEAKernelCubicWork

set_option autoImplicit false
set_option Elab.async false

/-! The complete preparation before the two ordered gcd screens. Both
arrays and all height/width envelopes come from the original kernel and
curve parameters; no pre-normalized input array is supplied by a caller. -/
namespace Cryptopals.SEAKernelValidationInputs

structure Report where
  derivative : List Int
  cubic : List Int
  work : Nat

def compute (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) : Report :=
  let derivative := SEAKernelDerivativeWork.compute csharp p kernel
  let cubic := SEAKernelCubicWork.compute csharp p a b
  ⟨derivative.values,cubic.values,derivative.work+cubic.work+5⟩

def budget (p parameterBits coefficientBits length : Nat) : Nat :=
  SEAKernelDerivativeWork.budget p coefficientBits length+SEAKernelCubicWork.budget p parameterBits+5

theorem complete_cost (csharp : Bool) (p parameterBits coefficientBits : Nat) (positive : 0<p)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (kernel : List Int) (bounded : SEASeriesReductionWork.Bounded kernel coefficientBits) :
    (compute csharp p a b kernel).work ≤ budget p parameterBits coefficientBits kernel.length := by
  have derivative := SEAKernelDerivativeWork.complete_cost csharp p coefficientBits positive kernel bounded
  have cubic := SEAKernelCubicWork.complete_cost csharp p parameterBits positive a b ha hb
  change (SEAKernelDerivativeWork.compute csharp p kernel).work+(SEAKernelCubicWork.compute csharp p a b).work+5 ≤ _
  unfold budget
  omega

theorem derivative_width (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) :
    (compute csharp p a b kernel).derivative.length ≤ kernel.length-1 :=
  SEAKernelDerivativeWork.result_width csharp p kernel

theorem cubic_width (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) :
    (compute csharp p a b kernel).cubic.length=4 := rfl

theorem prepared_canonical (csharp : Bool) (p : Nat) (oneLt : 1<p) (a b : Int) (kernel : List Int) :
    SchoofIntBridge.normalizeFieldArray p (compute csharp p a b kernel).derivative=(compute csharp p a b kernel).derivative ∧
    SchoofIntBridge.normalizeFieldArray p (compute csharp p a b kernel).cubic=(compute csharp p a b kernel).cubic :=
  ⟨SEAKernelDerivativeWork.result_canonical csharp p (by omega) kernel,SEAKernelCubicWork.result_canonical csharp p oneLt a b⟩

theorem prepared_heights (csharp : Bool) (p : Nat) (oneLt : 1<p) (a b : Int) (kernel : List Int) :
    SEASeriesReductionWork.Bounded (compute csharp p a b kernel).derivative p.size ∧
    SEASeriesReductionWork.Bounded (compute csharp p a b kernel).cubic p.size :=
  ⟨SEAKernelDerivativeWork.result_bits csharp p (by omega) kernel,SEAKernelCubicWork.result_bits csharp p oneLt a b⟩

theorem field_inputs (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (kernel : List Int) :
    SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p (compute csharp p a b kernel).derivative)=
      (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p kernel)).derivative ∧
    SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p (compute csharp p a b kernel).cubic)=
      SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p) :=
  ⟨SEAKernelDerivativeWork.result_field csharp p kernel,SEAKernelCubicWork.result_field csharp p (Fact.out : Nat.Prime p).pos a b⟩

theorem shape_envelope (csharp : Bool) (p degree : Nat) (a b : Int) (kernel : List Int) (length : kernel.length=degree+1) :
    (compute csharp p a b kernel).derivative.length ≤ degree ∧ (compute csharp p a b kernel).cubic.length=4 := by
  have derivative := derivative_width csharp p a b kernel
  rw [length,Nat.add_sub_cancel] at derivative
  exact ⟨derivative,cubic_width csharp p a b kernel⟩

theorem host_agreement (p : Nat) (positive : 0<p) (a b : Int) (kernel : List Int) :
    (compute false p a b kernel).derivative=(compute true p a b kernel).derivative ∧
    (compute false p a b kernel).cubic=(compute true p a b kernel).cubic :=
  ⟨SEAKernelDerivativeWork.host_agreement p positive kernel,SEAKernelCubicWork.host_agreement p positive a b⟩

end Cryptopals.SEAKernelValidationInputs
