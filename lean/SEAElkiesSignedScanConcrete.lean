import SEAElkiesCandidateInt
import SchoofFrobeniusTransport

set_option autoImplicit false

/-! Compose both host-shaped operands with the finite signed Elkies scan.
The only scan-specific host inputs left are checked addition and exact
comparison branch receipts. -/
namespace Cryptopals.SEAElkiesSignedScanConcrete

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SEAElkiesIncrementalBaseChange SEAElkiesCandidateOperand
open SEAElkiesSignedScan

-- Base change supplies the elliptic-curve proposition as a local instance
-- for the certified incremental additions.
set_option linter.style.haveILetI false in
theorem host_signed_operands_scan_recovers_trace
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
    (adds : ∀ steps : Nat, steps + 1 < d →
      VisitedAdd component.modulus
        (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        (qincrement component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
          (a : ZMod p) (componentBase component) steps)
        (componentBase component))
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
    ∃ candidate : Fin d × Bool,
      compare candidate = true ∧
        (∀ other, compare other = true → other = candidate) ∧
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
          (signedScalar d candidate : ZMod (2 * d + 1)) +
            (p : ZMod (2 * d + 1)) /
              (signedScalar d candidate : ZMod (2 * d + 1)) := by
  haveI : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic := by
    rw [← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  have twoNonzero : (2 : K) ≠ 0 := by
    intro zero
    have divides := (CharP.cast_eq_zero_iff K p 2).mp zero
    have bound : p ≤ 2 := Nat.le_of_dvd (by decide) divides
    have lower : 2 ≤ p := (Fact.out : Nat.Prime p).two_le
    omega
  have operands := SEAElkiesCandidateInt.component_signed_operands_int
    p a b twoNonzero component x y compatible onCurve d adds
  apply SEAElkiesSignedScanHostFrobenius.host_frobenius_signed_scan_recovers_trace
    p d a b component x y compatible onCurve odd point point_eq
    positive order distinct kernel monic degree closure python
    (fun candidate => signedRaw component.modulus
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
      (a : ZMod p) (componentBase component) candidate)
    (fun candidate => signedCertified (a : K) (b : K) twoNonzero
      (SchoofProjectiveScale.affineCertified
        (a : K) (b : K) x y onCurve) candidate)
    operands.1
    (by intro candidate; rw [point_eq]; exact operands.2 candidate)
    compare transcript

end Cryptopals.SEAElkiesSignedScanConcrete
