import SEAElkiesReachedAddOperand
import SEAElkiesReachedTrajectory

set_option autoImplicit false

namespace Cryptopals.SEAElkiesReachedAddOperandReduced

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesIncrementalBaseChange
open SEAElkiesReachedZeroOperands SEAElkiesReachedTrajectory
open SEAElkiesReachedAddOperand

theorem reached_operand_reduced {F : Type*} [Field F] [DecidableEq F]
    (component : RuntimeComponent F)
    (monic : component.modulus.Monic)
    (positive : 0 < component.modulus.natDegree)
    (rootNormalized : RootNormalized component)
    (f : F[X]) (a : F) (steps : Nat) (kind : Kind) :
    let left := qincrement component.modulus f a
      (componentBase component) steps
    let right := componentBase component
    ReducedPair component.modulus
      (operand component.modulus f left right kind) := by
  obtain ⟨leftZ, rightZ, crossX, crossY, leftY⟩ :=
    reached_add_operands_reduced component monic positive
      rootNormalized f a steps
  cases kind <;> assumption

end Cryptopals.SEAElkiesReachedAddOperandReduced
