import SEAElkiesReachedArrayBounds

set_option autoImplicit false

/-! The source adder's fifth zero-test operand is the left y coordinate,
reached when equal cross coordinates call doubling. Its array bound follows
from signed-root normalization and reduced projective-point propagation. -/
namespace Cryptopals.SEAElkiesReachedAddBounds

open Polynomial SchoofTorsionRing SchoofPairProjective
open SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedZeroOperands SEAElkiesReachedTrajectory
open SEAElkiesReachedArrayBounds SEAElkiesLeafTranscript
open SEAElkiesIncrementalBaseChange

theorem reached_left_y_array_bound (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (rootNormalized : RootNormalized component)
    (a : ZMod p) (steps : Nat) :
    let arrays := reifyValidComponent p original curve component valid
    let left := qincrement component.modulus curve a
      (componentBase component) steps
    (canonicalPair p left.y).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p left.y).timesY.length ≤ arrays.initial.length := by
  dsimp
  apply reducedPair_array_bound p curve component
    (reifyValidComponent p original curve component valid) valid.monic
  exact reducedY_qincrement component.modulus curve valid.monic
    valid.positive a (componentBase component)
    (reducedY_componentBase component valid.monic valid.positive
      rootNormalized) steps

end Cryptopals.SEAElkiesReachedAddBounds
