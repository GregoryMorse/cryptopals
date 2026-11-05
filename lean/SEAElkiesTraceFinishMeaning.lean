import SEAElkiesTraceFinishWork
import SEAElkiesCheckedTraceMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The parent's final inverse is justified by the actually accepted
checked eigenvalue. Every prerequisite, including prime ell and a nonzero
divisor, comes from the existing executed guard/membership/trace proof. -/
namespace Cryptopals.SEAElkiesTraceFinishMeaning

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (kernel : List Int)
variable (eigenvalue : Nat)
variable (checked : (SEAElkiesCheckedWork.compute csharp p a b ell kernel).result=some (some eigenvalue))

include checked

theorem complete_cost : (SEAElkiesTraceFinishWork.compute csharp p ell eigenvalue).work≤SEAElkiesTraceFinishWork.budget p ell := by
  have prime := SEAElkiesCheckedMembership.auxiliary_prime csharp p a b ell kernel eigenvalue checked
  exact SEAElkiesTraceFinishWork.complete_cost csharp p ell eigenvalue prime.pos
    (SEAElkiesCheckedWork.returned_bound csharp p a b ell kernel eigenvalue checked)

theorem succeeds : ∃ value,(SEAElkiesTraceFinishWork.compute csharp p ell eigenvalue).value=some value := by
  have : Fact (Nat.Prime ell) := ⟨SEAElkiesCheckedMembership.auxiliary_prime csharp p a b ell kernel eigenvalue checked⟩
  exact SEAElkiesTraceFinishWork.prime_nonzero_succeeds csharp p ell eigenvalue
    (SEAElkiesCheckedTraceMeaning.accepted_trace csharp p a b ell kernel eigenvalue checked).1

theorem returned_actual_trace (value : Nat)
    (returned : (SEAElkiesTraceFinishWork.compute csharp p ell eigenvalue).value=some value) :
    (value : ZMod ell)=(SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) := by
  have : Fact (Nat.Prime ell) := ⟨SEAElkiesCheckedMembership.auxiliary_prime csharp p a b ell kernel eigenvalue checked⟩
  exact (SEAElkiesTraceFinishWork.returned_field csharp p ell eigenvalue value returned).trans
    (SEAElkiesCheckedTraceMeaning.accepted_trace csharp p a b ell kernel eigenvalue checked).2.symm

theorem succeeds_with_actual_trace :
    ∃ value,(SEAElkiesTraceFinishWork.compute csharp p ell eigenvalue).value=some value ∧ value<ell ∧
      (value : ZMod ell)=(SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) := by
  obtain ⟨value,returned⟩ := succeeds csharp p a b ell kernel eigenvalue checked
  have prime := SEAElkiesCheckedMembership.auxiliary_prime csharp p a b ell kernel eigenvalue checked
  exact ⟨value,returned,SEAElkiesTraceFinishWork.returned_range csharp p ell eigenvalue value prime.pos returned,
    returned_actual_trace csharp p a b ell kernel eigenvalue checked value returned⟩

end Cryptopals.SEAElkiesTraceFinishMeaning
