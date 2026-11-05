import SEAAtkinWholeTargetWork
import SEAQuotientTargetSemantics
import SEAAtkinWholeScaleWork

set_option autoImplicit false
set_option Elab.async false

/-! Decode the actual two unreduced constant embeddings and literal X.
The returned scalar comes from the separately executed manual inverse;
it is not a supplied canonical-curve certificate. -/
namespace Cryptopals.SEAAtkinWholeInitial

open SchoofCanonicalCoefficients SchoofModularProductWork SchoofFixedCanonicalArrays
open SEAAtkinWholeTargetWork SEAQuotientTargetSemantics

theorem constant_decodes (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bits columns : Nat) (rows : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded rows columns bits)
    (n : Int) (state : State p input.initial) (answer : SEAAtkinWholeTargetWork.Value p input.initial.length)
    (returned : ((SEAAtkinWholeTargetWork.arithmetic host p input bits columns rows bounded).constant n state).value=some answer) :
    decode p input.initial answer.val=(n : SEAQuotientTargetSemantics.Value p input.initial) := by
  have meaning := SEAProgramDomain.sealed_meaning _ _ _ _
    (SEAQuotientTargetWork.raw_bounded host p p.size (Nat.lt_size_self p) input.initial input.canonical
      (by have large := input.large; omega) bits columns rows bounded) _ _
    (SEAQuotientTargetSemantics.raw_meaning host p p.size (Nat.lt_size_self p) input.initial input.canonical
      (by have large := input.large; omega) bits columns rows bounded)
  have law := meaning.constant n state answer returned
  rw [SEAQuotientTargetSemantics.signed_constant] at law
  exact law

theorem x_decodes (p : Nat) [Fact (Nat.Prime p)] (input : Input p) :
    decode p input.initial (x p input).val=AdjoinRoot.root (denote p (input.initial++[1])) := by
  change AdjoinRoot.mk _ (denote p [0,1])=AdjoinRoot.root _
  simp only [denote,SchoofIntBridge.castCoefficients,
    SchoofTorsionRing.fromCoefficients_cons,SchoofTorsionRing.fromCoefficients_empty,
    Int.cast_zero,Int.cast_one,Polynomial.C_0,Polynomial.C_1,mul_zero,add_zero,mul_one,zero_add,AdjoinRoot.root]

theorem scaled_a_field (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (j scale : Int)
    (returned : (SEAAtkinWholeScaleWork.compute host p j).value=some scale) :
    ((-3*scale : Int) : ZMod p)= -3*(j : ZMod p)/((j : ZMod p)-1728) := by
  rw [Int.cast_mul,Int.cast_neg,Int.cast_ofNat,SEAAtkinWholeScaleWork.returned_field host p j scale returned]
  ring

theorem scaled_b_field (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (j scale : Int)
    (returned : (SEAAtkinWholeScaleWork.compute host p j).value=some scale) :
    ((-2*scale : Int) : ZMod p)= -2*(j : ZMod p)/((j : ZMod p)-1728) := by
  rw [Int.cast_mul,Int.cast_neg,Int.cast_ofNat,SEAAtkinWholeScaleWork.returned_field host p j scale returned]
  ring

end Cryptopals.SEAAtkinWholeInitial
