import SchoofPsi3Root
import SchoofProjectiveScale

/-! The literal normalized ψ₃ host array through the certified Jacobian
    trace scan. -/
namespace Cryptopals.SchoofPsi3TraceBridge

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofProjectiveScale
open Cryptopals.SchoofPsi3Root
open Cryptopals.QuadraticTwistCount
open Polynomial

variable {E : Type*} [Field E] [DecidableEq E]

/-- The normalized integer ψ₃ coefficients accepted by the hosts supply
    the exact order-three point required by the full Jacobian trace scan.
    The Frobenius characteristic equation is the remaining trace premise. -/
theorem normalized_psi3_trace_scan (p : Nat) [Fact (Nat.Prime p)]
    (a b inverse3 : Int) (initial : List Int)
    (large : 3 < p)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (inverseLaw : (3 : ZMod p) * (inverse3 : ZMod p) = 1)
    (decomposition : normalizeIntegerCoefficients p
      [-a * a, 12 * b, 6 * a, 0, 3] inverse3 = initial ++ [1])
    (hom : ZMod p →+* E) (x y : E)
    [(QuadraticTwistCount.shortCurve (hom (a : ZMod p))
      (hom (b : ZMod p))).IsElliptic]
    (point : (QuadraticTwistCount.shortCurve (hom (a : ZMod p))
      (hom (b : ZMod p))).Nonsingular x y)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂
      hom x = 0)
    (characteristic actual : Nat) (actualBound : actual < 3)
    (frobenius twice : Certified (hom (a : ZMod p))
      (hom (b : ZMod p)))
    (frobeniusMap : (QuadraticTwistCount.shortCurve (hom (a : ZMod p))
      (hom (b : ZMod p))).Point →+
        (QuadraticTwistCount.shortCurve (hom (a : ZMod p))
          (hom (b : ZMod p))).Point)
    (frobeniusInjective : Function.Injective frobeniusMap)
    (frobeniusMeaning : decoded frobenius =
      frobeniusMap (decoded (affineCertified
        (hom (a : ZMod p)) (hom (b : ZMod p)) x y point)))
    (traceEquation : decoded twice +
      characteristic • decoded (affineCertified
        (hom (a : ZMod p)) (hom (b : ZMod p)) x y point) =
      actual • decoded frobenius) :
    Cryptopals.SchoofTraceCRT.matchingTraces 3
      (fun candidate => decide (SchoofProjective.samePoint
        (SchoofProjectiveScale.add
          (extension_psi3_conditions p a b large
            nonsingularBase hom).1 twice
          (SchoofProjectiveScale.scale
            (extension_psi3_conditions p a b large
            nonsingularBase hom).1 (characteristic % 3)
            (affineCertified (hom (a : ZMod p))
              (hom (b : ZMod p)) x y point))).raw
        (SchoofProjectiveScale.scale
          (extension_psi3_conditions p a b large
          nonsingularBase hom).1 candidate frobenius).raw)) = [actual] := by
  have conditions := extension_psi3_conditions p a b large
    nonsingularBase hom
  have rawRoot := normalized_psi3_root_is_raw p a b inverse3 initial
    inverseLaw decomposition hom x root
  have psiRoot : (hostPsi3 (hom (a : ZMod p))
      (hom (b : ZMod p))).eval x = 0 := by
    rw [← psi3_raw_eval₂ p a b hom x]
    exact rawRoot
  exact certified_psi3_trace_scan point conditions.1 conditions.2 psiRoot
    characteristic actual
    frobenius twice frobeniusMap frobeniusInjective frobeniusMeaning
    actualBound traceEquation

/-- The same exact source array reaches the coordinate-power Frobenius
    implementation. Only the characteristic equation itself is assumed. -/
theorem normalized_psi3_coordinate_trace_scan (p : Nat)
    [Fact (Nat.Prime p)] [CharP E p]
    (a b inverse3 : Int) (initial : List Int)
    (large : 3 < p)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (inverseLaw : (3 : ZMod p) * (inverse3 : ZMod p) = 1)
    (decomposition : normalizeIntegerCoefficients p
      [-a * a, 12 * b, 6 * a, 0, 3] inverse3 = initial ++ [1])
    (hom : ZMod p →+* E)
    [(QuadraticTwistCount.shortCurve (a : E) (b : E)).IsElliptic]
    (x y : E)
    (point : (QuadraticTwistCount.shortCurve (a : E) (b : E)).Nonsingular
      x y)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂
      hom x = 0)
    (actual : Nat) (actualBound : actual < 3)
    (traceEquation :
      SchoofFrobeniusPoint.shortCurveFrobenius (K := E) a b p
          (SchoofFrobeniusPoint.shortCurveFrobenius (K := E) a b p
            (decoded (affineCertified (a : E) (b : E) x y point))) +
        p • decoded (affineCertified (a : E) (b : E) x y point) =
        actual • (SchoofFrobeniusPoint.shortCurveFrobenius
          (K := E) a b p
            (decoded (affineCertified (a : E) (b : E) x y point)))) :
    Cryptopals.SchoofTraceCRT.matchingTraces 3
      (fun candidate => decide (SchoofProjective.samePoint
        (SchoofProjectiveScale.add
          (extension_psi3_conditions p a b large nonsingularBase hom).1
          (frobeniusTwiceCertified a b p x y point)
          (SchoofProjectiveScale.scale
            (extension_psi3_conditions p a b large nonsingularBase hom).1
            (p % 3) (affineCertified (a : E) (b : E) x y point))).raw
        (SchoofProjectiveScale.scale
          (extension_psi3_conditions p a b large nonsingularBase hom).1
          candidate (frobeniusCertified a b p x y point)).raw)) =
      [actual] := by
  have conditions := extension_psi3_conditions p a b large
    nonsingularBase hom
  have rawRoot := normalized_psi3_root_is_raw p a b inverse3 initial
    inverseLaw decomposition hom x root
  have psiRoot : (hostPsi3 (a : E) (b : E)).eval x = 0 := by
    have eq := psi3_raw_eval₂ p a b hom x
    rw [eq] at rawRoot
    simpa only [map_intCast] using rawRoot
  have nonsingularE : 4 * (a : E) ^ 3 + 27 * (b : E) ^ 2 ≠ 0 := by
    simpa only [map_intCast] using conditions.2
  exact certified_psi3_coordinate_trace_scan a b p x y point
    conditions.1 nonsingularE psiRoot actual actualBound traceEquation

end Cryptopals.SchoofPsi3TraceBridge
