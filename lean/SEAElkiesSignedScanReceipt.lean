import SEAElkiesSamePointBaseChange
import SEAElkiesSignedScanKernel

set_option autoImplicit false

/-! Finite source-shaped comparison receipts for the signed Elkies scan.
The actual operands still require a Python/C# execution refinement, but
the Boolean outcomes themselves are no longer abstract mathematical
premises: each carries exactly the reached zero/unit branch checks. -/
namespace Cryptopals.SEAElkiesSignedScanReceipt

open Polynomial SchoofPairProjective
open SEAElkiesSourceSamePointTrace SEAElkiesSamePointBaseChange
open SEAElkiesSignedScan SEAElkiesSignedScanKernel

theorem certified_source_signed_scan_recovers_trace
    (p : Nat) [Fact (Nat.Prime p)]
    (d : Nat) [Fact (Nat.Prime (2 * d + 1))]
    (a b : Int)
    {K : Type} [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [CharP K p]
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (point : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point)
    (positive : 0 < d) (order : addOrderOf point = 2 * d + 1)
    (distinct : (p : ZMod (2 * d + 1)) ≠ 0)
    (kernel : Polynomial (ZMod p))
    (monic : (kernel.map (algebraMap (ZMod p) K)).Monic)
    (degree : (kernel.map (algebraMap (ZMod p) K)).natDegree = d)
    (closure : ∀ i : Fin d,
      kernel.eval₂ (algebraMap (ZMod p) K)
        (WeierstrassCurve.Affine.Point.xCoord
          (SEAElkiesCyclicKernel.halfPoint point d i)) = 0)
    (psi f : Polynomial (ZMod p)) (x y : K)
    (root : psi.eval₂ (algebraMap (ZMod p) K) x = 0)
    (curveEquation : y * y = f.eval₂ (algebraMap (ZMod p) K) x)
    (frobeniusRaw : RawPoint (K := ZMod p))
    (candidateRaw : Fin d × Bool → RawPoint (K := ZMod p))
    (frobeniusPoint : SchoofProjectiveScale.Certified (a : K) (b : K))
    (candidatePoint : Fin d × Bool →
      SchoofProjectiveScale.Certified (a : K) (b : K))
    (frobeniusRawMeaning :
      SEAElkiesProjectiveBaseChange.fieldSpecializeHom
        (algebraMap (ZMod p) K) x y frobeniusRaw =
          frobeniusPoint.raw)
    (candidateRawMeaning : ∀ candidate,
      SEAElkiesProjectiveBaseChange.fieldSpecializeHom
        (algebraMap (ZMod p) K) x y (candidateRaw candidate) =
          (candidatePoint candidate).raw)
    (frobeniusMeaning :
      SchoofProjectiveScale.decoded frobeniusPoint =
        SchoofFrobeniusPoint.shortCurveFrobenius a b p point)
    (candidateMeaning : ∀ candidate,
      SchoofProjectiveScale.decoded (candidatePoint candidate) =
        signedHalf point d candidate)
    (compare : Fin d × Bool → Bool)
    (transcript : ∀ candidate,
      SameTrace psi f frobeniusRaw (candidateRaw candidate)
        (compare candidate)) :
    ∃ candidate : Fin d × Bool,
      compare candidate = true ∧
        (∀ other, compare other = true → other = candidate) ∧
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
          (signedScalar d candidate : ZMod (2 * d + 1)) +
            (p : ZMod (2 * d + 1)) /
              (signedScalar d candidate : ZMod (2 * d + 1)) := by
  have exact (candidate : Fin d × Bool) :
      compare candidate = true ↔
        SchoofFrobeniusPoint.shortCurveFrobenius a b p point =
          signedHalf point d candidate := by
    rw [SameTrace.decodedHom_iff (algebraMap (ZMod p) K)
      psi f (a : K) (b : K) x y root curveEquation
      frobeniusRaw (candidateRaw candidate)
      frobeniusPoint (candidatePoint candidate)
      frobeniusRawMeaning (candidateRawMeaning candidate)
      (compare candidate) (transcript candidate),
      frobeniusMeaning, candidateMeaning candidate]
  exact checked_kernel_signed_scan_recovers_trace p d a b point
    positive order distinct kernel monic degree closure compare exact

end Cryptopals.SEAElkiesSignedScanReceipt
