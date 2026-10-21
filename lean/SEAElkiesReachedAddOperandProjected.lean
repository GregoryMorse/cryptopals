import SEAElkiesReachedAddOperand
import SEAElkiesProjectedArrays

set_option autoImplicit false

namespace Cryptopals.SEAElkiesReachedAddOperandProjected

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesIncrementalBaseChange
open SEAElkiesArrayReification SEAElkiesProjectedArrays
open SEAElkiesProjectedPairs SEAElkiesReachedAddOperand

theorem operand_projected {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (left right : RawPoint (K := F))
    (leftProjected : ProjectedPoint left)
    (rightProjected : ProjectedPoint right) (kind : Kind) :
    ProjectedPair (operand psi f left right kind) := by
  cases kind with
  | leftZ => exact leftProjected.2.2
  | rightZ => exact rightProjected.2.2
  | crossX =>
      exact projected_qcrossX psi f left right leftProjected rightProjected
  | crossY =>
      exact projected_qcrossY psi f left right leftProjected rightProjected
  | leftY => exact leftProjected.2.1

theorem reached_operand_projected_condition (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (f : (ZMod p)[X]) (a : ZMod p) (steps : Nat) (kind : Kind) :
    let left := qincrement component.modulus f a
      (componentBase component) steps
    let right := componentBase component
    ∀ root, component.yRoot = some root →
      (canonicalPair p
        (operand component.modulus f left right kind)).timesY = [] := by
  dsimp only
  intro root selected
  have base : ProjectedPoint (componentBase component) := by
    simpa [componentBase, selected] using projected_qlinearBase root
  have current : ProjectedPoint (qincrement component.modulus f a
      (componentBase component) steps) :=
    projected_qincrement component.modulus f a
      (componentBase component) base steps
  exact projectedPair_array_timesY_empty p _
    (operand_projected component.modulus f _ _ current base kind)

end Cryptopals.SEAElkiesReachedAddOperandProjected
