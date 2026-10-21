import SEAElkiesProjectedPairs
import SEAElkiesArrayReification

set_option autoImplicit false

/-! Polynomial-pair projection entails the literal empty times-y list
required by both hosts' signed linear-component zero-test branch. -/
namespace Cryptopals.SEAElkiesProjectedArrays

open Polynomial SchoofTorsionRing SchoofPairProjective
open SchoofSplitTermination SEAElkiesLeafTranscript
open SEAElkiesIncrementalBaseChange SEAElkiesProjectedPairs
open SEAElkiesArrayReification

theorem projectedPair_array_timesY_empty (p : Nat) [Fact (Nat.Prime p)]
    (value : Pair (Polynomial (ZMod p)))
    (projected : ProjectedPair value) :
    (canonicalPair p value).timesY = [] := by
  change canonicalCoefficients p value.timesY = []
  rw [projected]
  exact canonicalCoefficients_zero p

theorem reached_add_projected_arrays (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (root : (ZMod p)[X]) (selected : component.yRoot = some root)
    (f : (ZMod p)[X]) (a : ZMod p) (steps : Nat) :
    let left := qincrement component.modulus f a
      (componentBase component) steps
    let right := componentBase component
    (canonicalPair p left.z).timesY = [] ∧
      (canonicalPair p right.z).timesY = [] ∧
      (canonicalPair p (qcrossX component.modulus f left right)).timesY = [] ∧
      (canonicalPair p (qcrossY component.modulus f left right)).timesY = [] ∧
      (canonicalPair p left.y).timesY = [] := by
  obtain ⟨leftZ, rightZ, crossX, crossY, leftY⟩ :=
    reached_add_operands_projected component root selected f a steps
  exact ⟨projectedPair_array_timesY_empty p _ leftZ,
    projectedPair_array_timesY_empty p _ rightZ,
    projectedPair_array_timesY_empty p _ crossX,
    projectedPair_array_timesY_empty p _ crossY,
    projectedPair_array_timesY_empty p _ leftY⟩

end Cryptopals.SEAElkiesProjectedArrays
