import SEAElkiesSignedScanKernelWitness

set_option autoImplicit false

/-! Full cyclic-kernel equality discharges every polynomial-shape and
half-multiple-root premise of the source-leaf signed return theorem. -/
namespace Cryptopals.SEAElkiesSignedScanFullKernelReturn

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SEAElkiesIncrementalBaseChange SEAElkiesCandidateOperand
open SEAElkiesSignedScan SEAElkiesSignedScanKernelWitness

-- The base-changed elliptic-curve proposition is installed locally for
-- the full-kernel shape witness.
set_option linter.style.haveILetI false in
theorem full_kernel_leaf_scan_returns_trace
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
    (full : kernel.map (algebraMap (ZMod p) K) =
      SEAElkiesCyclicKernel.cyclicKernel
        WeierstrassCurve.Affine.Point.xCoord point d)
    (lowerDescending : List (ZMod p))
    (leaf : SEAElkiesSourceBranchTrace.SourceLeafTranscript
      (a : ZMod p) (b : ZMod p) component d lowerDescending)
    (python : Bool)
    (compare : Fin d × Bool → Bool)
    (transcript : ∀ candidate,
      SEAElkiesSourceSamePointTrace.SameTrace component.modulus
        (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        (hostFrobenius python component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) p
          (componentBase component))
        (signedRaw component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
          (a : ZMod p) (componentBase component) candidate)
        (compare candidate)) :
    ∃ scalar : Nat,
      SEAElkiesSignedScanLoop.sourceResult d compare = some scalar ∧
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
          (scalar : ZMod (2 * d + 1)) +
            (p : ZMod (2 * d + 1)) / (scalar : ZMod (2 * d + 1)) := by
  haveI : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic := by
    rw [← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  have shape := full_kernel_supplies_scan p d a b point kernel full
  exact SEAElkiesSignedScanLeafReturn.source_leaf_signed_scan_returns_trace
    p d a b component x y compatible onCurve odd point point_eq
    positive order distinct kernel shape.1 shape.2.1 shape.2.2
    lowerDescending leaf python compare transcript

end Cryptopals.SEAElkiesSignedScanFullKernelReturn
