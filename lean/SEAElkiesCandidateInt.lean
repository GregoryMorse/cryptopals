import SEAElkiesCandidateOperand

set_option autoImplicit false

/-! Specialize the generic signed operand receipt to integer curve
coefficients and the prime-field algebra map used by the host. -/
namespace Cryptopals.SEAElkiesCandidateInt

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesCandidateOperand
open SEAElkiesIncrementalBaseChange SEAElkiesSignedScan

private theorem signedCertified_transport
    {K : Type} [Field K] [DecidableEq K]
    (a b a' b' : K)
    [(QuadraticTwistCount.shortCurve a b).IsElliptic]
    [(QuadraticTwistCount.shortCurve a' b').IsElliptic]
    (ha : a = a') (hb : b = b')
    (twoNonzero : (2 : K) ≠ 0) (x y : K)
    (onCurve : (QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (onCurve' : (QuadraticTwistCount.shortCurve a' b').Nonsingular x y)
    {d : Nat} (candidate : Fin d × Bool) :
    (signedCertified a b twoNonzero
      (SchoofProjectiveScale.affineCertified a b x y onCurve)
      candidate).raw =
      (signedCertified a' b' twoNonzero
        (SchoofProjectiveScale.affineCertified a' b' x y onCurve')
        candidate).raw := by
  cases ha
  cases hb
  rfl

-- This local proposition is intentionally installed as an instance while
-- the generic component theorem constructs dependent curve certificates.
set_option linter.style.haveILetI false in
theorem component_signed_operands_int
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type} [Field K] [Algebra (ZMod p) K] [DecidableEq K]
    [(QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (component : RuntimeComponent (ZMod p)) (x y : K)
    (compatible : component.compatibleOver
      (algebraMap (ZMod p) K)
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) x y)
    (onCurve : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x y)
    (d : Nat)
    (adds : ∀ steps : Nat, steps + 1 < d →
      VisitedAdd component.modulus
        (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        (qincrement component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
          (a : ZMod p) (componentBase component) steps)
        (componentBase component)) :
    (∀ candidate : Fin d × Bool,
      SEAElkiesProjectiveBaseChange.fieldSpecializeHom
        (algebraMap (ZMod p) K) x y
        (signedRaw component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
          (a : ZMod p) (componentBase component) candidate) =
        (signedCertified (a : K) (b : K) twoNonzero
          (SchoofProjectiveScale.affineCertified
            (a : K) (b : K) x y onCurve) candidate).raw) ∧
    (∀ candidate : Fin d × Bool,
      SchoofProjectiveScale.decoded
        (signedCertified (a : K) (b : K) twoNonzero
          (SchoofProjectiveScale.affineCertified
            (a : K) (b : K) x y onCurve) candidate) =
        signedHalf (SchoofProjectiveScale.decoded
          (SchoofProjectiveScale.affineCertified
            (a : K) (b : K) x y onCurve)) d candidate) := by
  have mapA : (algebraMap (ZMod p) K) (a : ZMod p) = (a : K) := by simp
  have mapB : (algebraMap (ZMod p) K) (b : ZMod p) = (b : K) := by simp
  haveI : (QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic := by
    simpa [mapA, mapB] using
      (inferInstance : (QuadraticTwistCount.shortCurve
        (a : K) (b : K)).IsElliptic)
  have onCurve' : (QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).Nonsingular x y := by
    simpa [mapA, mapB] using onCurve
  have operands := component_signed_operands
    (algebraMap (ZMod p) K)
    (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
    (a : ZMod p) (b : ZMod p) twoNonzero component x y
    compatible onCurve' d adds
  constructor
  · intro candidate
    have raw := operands.1 candidate
    rw [signedCertified_transport
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))
      (a : K) (b : K) mapA mapB twoNonzero x y
      onCurve' onCurve candidate] at raw
    exact raw
  · intro candidate
    exact decoded_signedCertified (a : K) (b : K) twoNonzero
      (SchoofProjectiveScale.affineCertified
        (a : K) (b : K) x y onCurve) candidate

end Cryptopals.SEAElkiesCandidateInt
