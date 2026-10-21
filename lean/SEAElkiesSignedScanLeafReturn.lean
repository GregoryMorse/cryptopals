import SEAElkiesSignedScanReturn
import SEAElkiesSourceBranchTrace

set_option autoImplicit false

/-! A source leaf supplies the checked addition decisions for the
signed scan. Positive and negative comparisons retain separate exact
`SameTrace` receipts. -/
namespace Cryptopals.SEAElkiesSignedScanLeafReturn

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SEAElkiesIncrementalBaseChange SEAElkiesCandidateOperand
open SEAElkiesSignedScan

theorem source_leaf_signed_scan_returns_trace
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
  apply SEAElkiesSignedScanReturn.host_signed_scan_returns_trace
    p d a b component x y compatible onCurve odd point point_eq
    positive order distinct kernel monic degree closure
    (fun steps bound => (leaf.1 steps bound).visited)
    python compare transcript

end Cryptopals.SEAElkiesSignedScanLeafReturn
