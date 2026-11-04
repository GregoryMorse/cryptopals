import SEAKernelGcdScreens

set_option autoImplicit false
set_option Elab.async false

/-! Rejected derivative screens retain exactly their prepared prefix and
first gcd work. In particular a positive-degree kernel with zero formal
derivative cannot reach the cubic gcd. No ell<p assumption is used. -/
namespace Cryptopals.SEAKernelGcdRejection

open SchoofIntBridge SchoofCrtStepWork SEAKernelGcdRawFinish

theorem failed_first_prefix (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (failed : (sourceMonicGcd p (kernel low) (SEAKernelValidationInputs.compute csharp p a b (kernel low)).derivative).length≠1) :
    SEAKernelGcdScreens.compute csharp p a b low=
      let inputs := SEAKernelValidationInputs.compute csharp p a b (kernel low)
      have canonical := SEAKernelValidationInputs.prepared_canonical csharp p (Fact.out : Nat.Prime p).one_lt a b (kernel low)
      let first := SEAKernelGcdWork.compute (!csharp) p low inputs.derivative canonical.1
      ⟨false,1,inputs.work+first.work+charge first.values.length 1+4⟩ := by
  dsimp only [SEAKernelGcdScreens.compute]
  simp only [SEAKernelGcdWork.result_exact,ite_eq_right failed]

theorem empty_derivative_rejected (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (positiveDegree : 0<low.length) (empty : (SEAKernelValidationInputs.compute csharp p a b (kernel low)).derivative=[]) :
    (SEAKernelGcdScreens.compute csharp p a b low).accepted=false := by
  have failed : (sourceMonicGcd p (kernel low) (SEAKernelValidationInputs.compute csharp p a b (kernel low)).derivative).length≠1 := by
    rw [empty,source_empty_exact,canonical_length]
    omega
  rw [failed_first_prefix csharp p a b low failed]

theorem empty_derivative_uses_one_gcd (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (positiveDegree : 0<low.length) (empty : (SEAKernelValidationInputs.compute csharp p a b (kernel low)).derivative=[]) :
    (SEAKernelGcdScreens.compute csharp p a b low).gcds=1 := by
  have failed : (sourceMonicGcd p (kernel low) (SEAKernelValidationInputs.compute csharp p a b (kernel low)).derivative).length≠1 := by
    rw [empty,source_empty_exact,canonical_length]
    omega
  rw [failed_first_prefix csharp p a b low failed]

end Cryptopals.SEAKernelGcdRejection
