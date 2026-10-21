import SEAElkiesReachedAddBounds

set_option autoImplicit false

/-! One source-facing receipt for every operand that the branch-ordered
point adder can send to the polynomial-pair zero test. -/
namespace Cryptopals.SEAElkiesReachedAddAllBounds

open Polynomial SchoofTorsionRing SchoofPairProjective
open SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedZeroOperands SEAElkiesReachedTrajectory
open SEAElkiesReachedArrayBounds SEAElkiesLeafTranscript
open SEAElkiesIncrementalBaseChange

theorem reached_add_array_bounds (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (rootNormalized : RootNormalized component)
    (a : ZMod p) (steps : Nat) :
    let arrays := reifyValidComponent p original curve component valid
    let left := qincrement component.modulus curve a
      (componentBase component) steps
    let right := componentBase component
    ((canonicalPair p left.z).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p left.z).timesY.length ≤ arrays.initial.length) ∧
    ((canonicalPair p right.z).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p right.z).timesY.length ≤ arrays.initial.length) ∧
    ((canonicalPair p (qcrossX component.modulus curve left right)).constant.length ≤
        arrays.initial.length ∧
      (canonicalPair p (qcrossX component.modulus curve left right)).timesY.length ≤
        arrays.initial.length) ∧
    ((canonicalPair p (qcrossY component.modulus curve left right)).constant.length ≤
        arrays.initial.length ∧
      (canonicalPair p (qcrossY component.modulus curve left right)).timesY.length ≤
        arrays.initial.length) ∧
    ((canonicalPair p left.y).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p left.y).timesY.length ≤ arrays.initial.length) := by
  dsimp
  obtain ⟨leftZ, rightZ, crossX, crossY, _⟩ :=
    reached_add_operands_reduced component valid.monic valid.positive
      rootNormalized curve a steps
  let arrays := reifyValidComponent p original curve component valid
  exact ⟨reducedPair_array_bound p curve component arrays valid.monic _ leftZ,
    reducedPair_array_bound p curve component arrays valid.monic _ rightZ,
    reducedPair_array_bound p curve component arrays valid.monic _ crossX,
    reducedPair_array_bound p curve component arrays valid.monic _ crossY,
    SEAElkiesReachedAddBounds.reached_left_y_array_bound p original curve
      component valid rootNormalized a steps⟩

end Cryptopals.SEAElkiesReachedAddAllBounds
