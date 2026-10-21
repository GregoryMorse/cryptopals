import SEAElkiesFrobeniusOperand
import SEAElkiesSignedScanReceipt

set_option autoImplicit false

/-! Connect the Python and C# Frobenius schedules to the finite signed
Elkies comparison scan. The candidate multiplication operands and each
source comparison transcript remain explicit inputs. -/
namespace Cryptopals.SEAElkiesSignedScanHostFrobenius

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesFrobeniusOperand SEAElkiesSignedScanReceipt
open SEAElkiesSignedScan SEAElkiesLeafTranscript

theorem host_frobenius_signed_scan_recovers_trace
    (p : Nat) [Fact (Nat.Prime p)]
    (d : Nat) [Fact (Nat.Prime (2 * d + 1))]
    (a b : Int)
    {K : Type} [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [CharP K p]
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (component : RuntimeComponent (ZMod p))
    (x y : K)
    (compatible : component.compatibleOver
      (algebraMap (ZMod p) K)
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) x y)
    (onCurve : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x y)
    (odd : p % 2 = 1)
    (point : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point)
    (point_eq : point = SchoofProjectiveScale.decoded
      (SchoofProjectiveScale.affineCertified
        (a : K) (b : K) x y onCurve))
    (positive : 0 < d) (order : addOrderOf point = 2 * d + 1)
    (distinct : (p : ZMod (2 * d + 1)) ≠ 0)
    (kernel : Polynomial (ZMod p))
    (monic : (kernel.map (algebraMap (ZMod p) K)).Monic)
    (degree : (kernel.map (algebraMap (ZMod p) K)).natDegree = d)
    (closure : ∀ i : Fin d,
      kernel.eval₂ (algebraMap (ZMod p) K)
        (WeierstrassCurve.Affine.Point.xCoord
          (SEAElkiesCyclicKernel.halfPoint point d i)) = 0)
    (python : Bool)
    (candidateRaw : Fin d × Bool → RawPoint (K := ZMod p))
    (candidatePoint : Fin d × Bool →
      SchoofProjectiveScale.Certified (a : K) (b : K))
    (candidateRawMeaning : ∀ candidate,
      SEAElkiesProjectiveBaseChange.fieldSpecializeHom
        (algebraMap (ZMod p) K) x y (candidateRaw candidate) =
          (candidatePoint candidate).raw)
    (candidateMeaning : ∀ candidate,
      SchoofProjectiveScale.decoded (candidatePoint candidate) =
        signedHalf point d candidate)
    (compare : Fin d × Bool → Bool)
    (transcript : ∀ candidate,
      SEAElkiesSourceSamePointTrace.SameTrace component.modulus
        (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        (hostFrobenius python component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) p
          (componentBase component))
        (candidateRaw candidate) (compare candidate)) :
    ∃ candidate : Fin d × Bool,
      compare candidate = true ∧
        (∀ other, compare other = true → other = candidate) ∧
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
          (signedScalar d candidate : ZMod (2 * d + 1)) +
            (p : ZMod (2 * d + 1)) /
              (signedScalar d candidate : ZMod (2 * d + 1)) := by
  have receipt := component_hostFrobenius_receipt p a b component
    odd x y compatible onCurve python
  apply certified_source_signed_scan_recovers_trace p d a b point
    positive order distinct kernel monic degree closure
    component.modulus
    (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
    x y compatible.1 (by simpa [pow_two] using compatible.2.1)
    (hostFrobenius python component.modulus
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) p
      (componentBase component))
    candidateRaw
    (SchoofProjectiveScale.frobeniusCertified a b p x y onCurve)
    candidatePoint receipt.1 candidateRawMeaning
    (by simpa only [point_eq] using receipt.2)
    candidateMeaning compare transcript

end Cryptopals.SEAElkiesSignedScanHostFrobenius
