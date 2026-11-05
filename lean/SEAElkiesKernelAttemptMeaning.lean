import SEAElkiesKernelAttemptWork
import SEAElkiesCheckedAttemptMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Actual-trace correctness after the separate executed Vélu comparison,
checked scan/membership and final inverse, without a proposed trace. -/
namespace Cryptopals.SEAElkiesKernelAttemptMeaning

open SEAElkiesKernelAttemptWork

theorem returned_actual_trace (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (value : Value)
    (returned : (compute csharp p a b ell root target).value=some value) :
    (value.trace : ZMod ell)=(SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) := by
  obtain ⟨kernel,_,_,checked⟩ := returned_witness csharp p a b ell root target value returned
  exact SEAElkiesCheckedAttemptMeaning.returned_actual_trace csharp p a b ell root target kernel value checked

theorem returned_trace_range (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (value : Value)
    (returned : (compute csharp p a b ell root target).value=some value) : value.trace<ell := by
  obtain ⟨kernel,_,_,checked⟩ := returned_witness csharp p a b ell root target value returned
  exact SEAElkiesCheckedAttemptWork.returned_trace_range csharp p a b ell root target kernel value checked

end Cryptopals.SEAElkiesKernelAttemptMeaning
