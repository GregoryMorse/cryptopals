import SEAElkiesCheckedAttemptWork
import SEAElkiesTraceFinishMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Geometric actual-trace meaning is kept separate from the literal
checked suffix and its integer-cost proof. -/
namespace Cryptopals.SEAElkiesCheckedAttemptMeaning

open SEAElkiesCheckedAttemptWork

theorem returned_actual_trace (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (kernel : List Int) (value : Value)
    (returned : (compute csharp p a b ell root target kernel).value=some value) :
    (value.trace : ZMod ell)=(SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) := by
  have inputs := returned_inputs csharp p a b ell root target kernel value returned
  exact SEAElkiesTraceFinishMeaning.returned_actual_trace csharp p a b ell kernel value.eigenvalue inputs.1 value.trace inputs.2.1

end Cryptopals.SEAElkiesCheckedAttemptMeaning
