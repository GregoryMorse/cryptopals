import SEAElkiesSelectedRoot

set_option autoImplicit false

/-! An accepted full kernel may be named by a different generator than the
source component point. A nonzero root selects its own generator and the
same signed-return result. -/
namespace Cryptopals.SEAElkiesSelectedRootReturn

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SEAElkiesIncrementalBaseChange SEAElkiesCandidateOperand
open SEAElkiesSignedScan

-- Base change supplies the local elliptic-curve instance used by the
-- selected-root subgroup theorem.
set_option linter.style.haveILetI false in
theorem selected_root_leaf_scan_returns_trace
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
    (positive : 0 < d)
    (generator : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point)
    (generatorOrder : addOrderOf generator = 2 * d + 1)
    (nonzero : point ≠ 0)
    (distinct : (p : ZMod (2 * d + 1)) ≠ 0)
    (kernel : Polynomial (ZMod p))
    (root : kernel.eval₂ (algebraMap (ZMod p) K)
      (WeierstrassCurve.Affine.Point.xCoord point) = 0)
    (full : kernel.map (algebraMap (ZMod p) K) =
      SEAElkiesCyclicKernel.cyclicKernel
        WeierstrassCurve.Affine.Point.xCoord generator d)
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
  have selected := SEAElkiesSelectedRoot.selected_root_generates_full_kernel
    p d a b generator point generatorOrder kernel full nonzero root
  exact SEAElkiesSignedScanFullKernelReturn.full_kernel_leaf_scan_returns_trace
    p d a b component x y compatible onCurve odd point point_eq
    positive selected.1 distinct kernel selected.2 lowerDescending leaf
    python compare transcript

end Cryptopals.SEAElkiesSelectedRootReturn
