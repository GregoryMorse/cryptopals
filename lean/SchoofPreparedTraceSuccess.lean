import SchoofFrobeniusInputValidity

/-! The optimized source preparation supplies the three certified group
points required by the actual incremental trace scan. Only the genuine
torsion order and geometric Frobenius equation remain mathematical inputs. -/
namespace Cryptopals.SchoofPreparedTraceSuccess

open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofProjectiveScale
open Cryptopals.SchoofFrobeniusPreparation
open Cryptopals.QuadraticTwistCount

variable {K : Type*} [Field K] [DecidableEq K]

theorem prepared_certified_coordinates (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (a b : Int) (x y : K)
    (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y)
    (reduce : List Int → List Int) (f : List Int) (yRoot : Option (List Int))
    (reduceMeaning : ∀ values, polyAt p hom x (reduce values) = polyAt p hom x values)
    (rootMeaning : ∀ root, yRoot = some root → polyAt p hom x root = y)
    (odd : p % 2 = 1) (curve : y * y = polyAt p hom x f) :
    let inputs := prepare p p reduce f yRoot
    mapPoint (integerPairAt p hom x y) inputs.point =
        (affineCertified (a : K) (b : K) x y onCurve).raw ∧
      mapPoint (integerPairAt p hom x y) inputs.image =
        (frobeniusCertified a b p x y onCurve).raw ∧
      mapPoint (integerPairAt p hom x y) inputs.second =
        (frobeniusTwiceCertified a b p x y onCurve).raw := by
  exact prepare_meaning p p hom x y reduce f yRoot reduceMeaning rootMeaning odd curve

theorem prepared_trace_success (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic]
    (x y : K) (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y)
    (ops : Arithmetic Coordinate)
    (laws : Laws ops (integerPairAt p hom x y))
    (reduce : List Int → List Int) (f : List Int) (yRoot : Option (List Int))
    (reduceMeaning : ∀ values, polyAt p hom x (reduce values) = polyAt p hom x values)
    (rootMeaning : ∀ root, yRoot = some root → polyAt p hom x root = y)
    (odd : p % 2 = 1) (curve : y * y = polyAt p hom x f)
    (twoNonzero : (2 : K) ≠ 0) (ell actual : Nat)
    (pointOrder : addOrderOf (WeierstrassCurve.Affine.Point.some x y onCurve) = ell)
    (actualBound : actual < ell)
    (traceEquation :
      SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
          (SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
            (WeierstrassCurve.Affine.Point.some x y onCurve)) +
        p • WeierstrassCurve.Affine.Point.some x y onCurve =
        actual • SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
          (WeierstrassCurve.Affine.Point.some x y onCurve))
    (result : List Nat)
    (returned : SchoofIntegerExceptions.traceScan ops (curveA reduce a) p ell
      (prepare p p reduce f yRoot).point (prepare p p reduce f yRoot).image
      (prepare p p reduce f yRoot).second = .returned result) : result = [actual] := by
  let denote := integerPairAt p hom x y
  have aMeaning : denote (curveA reduce a) = (a : K) :=
    curveA_meaning p hom x y reduce reduceMeaning a
  let : (shortCurve (denote (curveA reduce a)) (b : K)).IsElliptic := by
    rw [aMeaning]
    infer_instance
  have scan := SchoofIntegerTraceRecovery.successful_traceScan_singleton ops denote laws
    (curveA reduce a) (b : K) twoNonzero p ell actual
  rw [aMeaning] at scan
  have meanings := prepared_certified_coordinates p hom a b x y onCurve reduce f yRoot
    reduceMeaning rootMeaning odd curve
  have imageOrder : addOrderOf (decoded (frobeniusCertified a b p x y onCurve)) = ell := by
    rw [decoded_frobeniusCertified,
      SchoofTraceCRT.add_order_preserved_by_injective_map
        (SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p)
        (SchoofFrobeniusPoint.shortCurveFrobenius_injective (K := K) a b p),
      decoded_affineCertified]
    exact pointOrder
  have optionReturned := congrArg SchoofIntegerExceptions.Outcome.erase returned
  rw [SchoofIntegerExceptions.erase_traceScan, SchoofIntegerExceptions.erase_returned] at optionReturned
  apply scan (prepare p p reduce f yRoot).point (prepare p p reduce f yRoot).image
    (prepare p p reduce f yRoot).second
    (affineCertified (a : K) (b : K) x y onCurve)
    (frobeniusCertified a b p x y onCurve) (frobeniusTwiceCertified a b p x y onCurve)
    meanings.1 meanings.2.1 meanings.2.2 _ imageOrder actualBound _ result optionReturned
  · simpa only [decoded_affineCertified] using pointOrder
  · simpa only [decoded_frobeniusTwiceCertified, decoded_frobeniusCertified,
      decoded_affineCertified] using traceEquation

end Cryptopals.SchoofPreparedTraceSuccess
