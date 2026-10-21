import SEAElkiesAcceptedGeneratorCast

set_option autoImplicit false

/-! The source factor's existential full-kernel certificate can drive
signed recovery at any nonzero component root of that factor. -/
namespace Cryptopals.SEAElkiesAcceptedGeneratorReturn

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SEAElkiesIncrementalBaseChange SEAElkiesCandidateOperand
open SEAElkiesSignedScan

set_option linter.style.haveILetI false in
theorem accepted_generator_leaf_scan_returns_trace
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
    (nonzero : point ≠ 0)
    (distinct : (p : ZMod (2 * d + 1)) ≠ 0)
    (kernel : Polynomial (ZMod p))
    (root : kernel.eval₂ (algebraMap (ZMod p) K)
      (WeierstrassCurve.Affine.Point.xCoord point) = 0)
    (accepted :
      ∃ generator : (QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod p) K) (a : ZMod p))
        ((algebraMap (ZMod p) K) (b : ZMod p))).Point,
        addOrderOf generator = 2 * d + 1 ∧
          kernel.map (algebraMap (ZMod p) K) =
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
  obtain ⟨generator, generatorOrder, full⟩ :=
    SEAElkiesAcceptedGeneratorCast.accepted_generator_cast
      p d a b kernel accepted
  exact SEAElkiesSelectedRootReturn.selected_root_leaf_scan_returns_trace
    p d a b component x y compatible onCurve odd point point_eq
    positive generator generatorOrder nonzero distinct kernel root full
    lowerDescending leaf python compare transcript

end Cryptopals.SEAElkiesAcceptedGeneratorReturn
