import SEAElkiesSignedSameProjected
import SEAElkiesReachedArrayBounds

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! Typed index for the four source same-point zero-test operands,
including their actual reduction and signed-linear projection proofs. -/
namespace Cryptopals.SEAElkiesSignedSameOperand

open Polynomial SchoofTorsionRing SchoofPairProjective
open SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesFrobeniusOperand SEAElkiesCandidateOperand
open SEAElkiesLeafTranscript
open SEAElkiesReachedZeroOperands SEAElkiesReachedTrajectory
open SEAElkiesSignedSameProjected SEAElkiesArrayReification

inductive Kind
  | leftZ | rightZ | crossX | crossY

noncomputable def signedValue (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p)) (a : ZMod p)
    (python : Bool) {d : Nat} (candidate : Fin d × Bool) :
    Kind → Pair (Polynomial (ZMod p)) :=
  let left := hostFrobenius python component.modulus curve p
    (componentBase component)
  let right := signedRaw component.modulus curve a
    (componentBase component) candidate
  fun
    | .leftZ => left.z
    | .rightZ => right.z
    | .crossX => qsameCrossX component.modulus curve left right
    | .crossY => qsameCrossY component.modulus curve left right

theorem signed_value_reduced (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (a : ZMod p) (python : Bool)
    {d : Nat} (candidate : Fin d × Bool) (kind : Kind) :
    ReducedPair component.modulus
      (signedValue p component curve a python candidate kind) := by
  obtain ⟨leftZ, rightZ, crossX, crossY⟩ :=
    reached_signed_same_operands_reduced component valid.monic
      valid.positive curve a p python candidate
  cases kind <;> simp only [signedValue] <;> assumption

theorem signed_value_projected (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p)) (a : ZMod p)
    (python : Bool) {d : Nat} (candidate : Fin d × Bool)
    (kind : Kind) :
    ∀ root, component.yRoot = some root →
      (canonicalPair p
        (signedValue p component curve a python candidate kind)).timesY =
          [] := by
  intro root selected
  obtain ⟨leftZ, rightZ, crossX, crossY⟩ :=
    signed_same_projected_arrays p component root selected
      curve a python candidate
  cases kind <;> simp only [signedValue] <;> assumption

end Cryptopals.SEAElkiesSignedSameOperand
