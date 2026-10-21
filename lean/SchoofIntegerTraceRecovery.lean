import SchoofIntegerTraceScan

/-! Compose the actual scalar/add/compare scan with the geometric trace
equation. This theorem certifies every successful component result;
termination of the exception-driven component refinement is separate. -/
namespace Cryptopals.SchoofIntegerTraceRecovery

open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofProjectiveScale
open Cryptopals.QuadraticTwistCount

def traceScan {R : Type*} (ops : Arithmetic R) (a : R)
    (characteristic ell : Nat) (point image second : SchoofProjective.Point R) :
    Option (List Nat) :=
  (SchoofIntegerScalar.scalePoint ops a (characteristic % ell) point).bind fun scaled =>
    (SchoofIntegerProjective.addHost ops a second scaled).bind fun target =>
      SchoofIntegerTraceScan.matchesFrom ops a target image ell 0
        (SchoofIntegerProjective.infinity ops)

theorem successful_traceScan_singleton {R K : Type*} [Field K] [DecidableEq K]
    (ops : Arithmetic R) (denote : R → K) (laws : Laws ops denote)
    (a : R) (b : K) [(shortCurve (denote a) b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) (characteristic ell actual : Nat)
    (point image second : SchoofProjective.Point R)
    (certPoint certImage certSecond : Certified (denote a) b)
    (pointMeaning : mapPoint denote point = certPoint.raw)
    (imageMeaning : mapPoint denote image = certImage.raw)
    (secondMeaning : mapPoint denote second = certSecond.raw)
    (pointOrder : addOrderOf (decoded certPoint) = ell)
    (imageOrder : addOrderOf (decoded certImage) = ell)
    (actualBound : actual < ell)
    (traceEquation : decoded certSecond + characteristic • decoded certPoint =
      actual • decoded certImage)
    (result : List Nat)
    (returned : traceScan ops a characteristic ell point image second = some result) :
    result = [actual] := by
  unfold traceScan at returned
  obtain ⟨scaled, scaledReturned, afterScale⟩ := Option.bind_eq_some_iff.mp returned
  obtain ⟨target, targetReturned, afterTarget⟩ := Option.bind_eq_some_iff.mp afterScale
  let certScaled := SchoofProjectiveScale.scale twoNonzero (characteristic % ell) certPoint
  let certTarget := SchoofProjectiveScale.add twoNonzero certSecond certScaled
  have scaledMeaning : mapPoint denote scaled = certScaled.raw :=
    SchoofIntegerScalar.scalePoint_meaning ops denote laws a b twoNonzero
      (characteristic % ell) point scaled certPoint pointMeaning scaledReturned
  have targetMeaning : mapPoint denote target = certTarget.raw := by
    rw [addHost_meaning ops denote laws a second scaled target targetReturned,
      secondMeaning, scaledMeaning]
    rfl
  have listMeaning := SchoofIntegerTraceScan.matchesFrom_meaning
    ops denote laws a b twoNonzero target image certTarget certImage
    targetMeaning imageMeaning ell 0 (SchoofIntegerProjective.infinity ops)
    (SchoofProjectiveScale.zero (denote a) b) (infinity_meaning ops denote laws)
    result afterTarget
  rw [decoded_zero, SchoofTraceCRT.incrementalMatches_eq_matchingTraces] at listMeaning
  have reducedScalar : (characteristic % ell) • decoded certPoint =
      characteristic • decoded certPoint := by
    simpa only [pointOrder] using mod_addOrderOf_nsmul (decoded certPoint) characteristic
  have targetEquation : decoded certTarget = actual • decoded certImage := by
    rw [show certTarget = SchoofProjectiveScale.add twoNonzero certSecond certScaled by rfl,
      decoded_add, show certScaled = SchoofProjectiveScale.scale twoNonzero
        (characteristic % ell) certPoint by rfl, decoded_scale, reducedScalar]
    exact traceEquation
  rw [listMeaning, targetEquation]
  simpa only [nsmul_zero, add_zero] using
    SchoofTraceCRT.matching_group_traces_singleton ell 0 actual
    (0 : (shortCurve (denote a) b).Point) (decoded certImage)
    (actual • decoded certImage) imageOrder actualBound (by simp)

end Cryptopals.SchoofIntegerTraceRecovery
