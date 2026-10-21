import SEAElkiesReachedTrajectory
import SEAElkiesComponentReification

set_option autoImplicit false

/-! Array bounds for the four zero tests potentially reached by one
signed Elkies `same_point` call. They follow from the actual quotient
operations and the valid component's monic source modulus. -/
namespace Cryptopals.SEAElkiesReachedArrayBounds

open Polynomial SchoofTorsionRing SchoofPairProjective
open SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedZeroOperands SEAElkiesReachedTrajectory
open SEAElkiesCandidateOperand SEAElkiesFrobeniusOperand
open SEAElkiesLeafTranscript

theorem reducedPair_array_bound (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (arrays : SourceArrays p curve component)
    (monic : component.modulus.Monic)
    (value : Pair (Polynomial (ZMod p)))
    (reduced : ReducedPair component.modulus value) :
    (canonicalPair p value).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p value).timesY.length ≤ arrays.initial.length := by
  have bounds := arrays.reducedOperandBounds p curve component monic value
  rwa [reduced] at bounds

theorem signed_same_array_bounds (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (a : ZMod p) (python : Bool)
    {d : Nat} (candidate : Fin d × Bool) :
    let arrays := reifyValidComponent p original curve component valid
    let left := hostFrobenius python component.modulus curve p
      (componentBase component)
    let right := signedRaw component.modulus curve a
      (componentBase component) candidate
    ((canonicalPair p left.z).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p left.z).timesY.length ≤ arrays.initial.length) ∧
    ((canonicalPair p right.z).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p right.z).timesY.length ≤ arrays.initial.length) ∧
    ((canonicalPair p (qsameCrossX component.modulus curve left right)).constant.length ≤
        arrays.initial.length ∧
      (canonicalPair p (qsameCrossX component.modulus curve left right)).timesY.length ≤
        arrays.initial.length) ∧
    ((canonicalPair p (qsameCrossY component.modulus curve left right)).constant.length ≤
        arrays.initial.length ∧
      (canonicalPair p (qsameCrossY component.modulus curve left right)).timesY.length ≤
        arrays.initial.length) := by
  dsimp
  obtain ⟨leftReduced, rightReduced, crossXReduced, crossYReduced⟩ :=
    reached_signed_same_operands_reduced component valid.monic
      valid.positive curve a p python candidate
  exact ⟨reducedPair_array_bound p curve component
      (reifyValidComponent p original curve component valid)
      valid.monic _ leftReduced,
    reducedPair_array_bound p curve component
      (reifyValidComponent p original curve component valid)
      valid.monic _ rightReduced,
    reducedPair_array_bound p curve component
      (reifyValidComponent p original curve component valid)
      valid.monic _ crossXReduced,
    reducedPair_array_bound p curve component
      (reifyValidComponent p original curve component valid)
      valid.monic _ crossYReduced⟩

end Cryptopals.SEAElkiesReachedArrayBounds
