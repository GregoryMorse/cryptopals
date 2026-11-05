import SEAElkiesConstructedKernelMeaning
import SEAElkiesCheckedKernelEnvelope

set_option autoImplicit false
set_option Elab.async false

/-! The actual constructor return discharges every degree and cell-height
condition of the checked-wrapper's original-parameter cost envelope. -/
namespace Cryptopals.SEAElkiesConstructedKernelWork

open SEAKernelConstructionPrograms

theorem checked_complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b targetA targetB coordinateSum : Int)
    (answer : List Int) (returned : (compute csharp p ell a b targetA targetB coordinateSum).value=some answer) :
    (SEAElkiesCheckedWork.compute csharp p a b ell answer).cost≤
      SEAElkiesCheckedKernelEnvelope.budget csharp p a b ell (degree ell) := by
  have header := SEAElkiesConstructedKernelMeaning.returned_header csharp p ell a b targetA targetB coordinateSum answer returned
  have domain := (SEAKernelHeaderWork.accepted_iff csharp p ell).mp header
  have length := (SEAElkiesConstructedKernelMeaning.returned_answer csharp p ell a b targetA targetB coordinateSum answer returned).1
  exact SEAElkiesCheckedKernelEnvelope.complete_cost csharp p domain.1 a b ell domain.2.1 (degree ell)
    (SEACoefficientIndices.degree_positive ell domain.2.1) answer length
    (SEAElkiesConstructedKernelMeaning.returned_bits csharp p ell a b targetA targetB coordinateSum answer returned)

end Cryptopals.SEAElkiesConstructedKernelWork
