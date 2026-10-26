import SchoofConstructedPointAttempt

set_option autoImplicit false

/-! Complete attempt meanings. Exact split coordinates survive all setup
and selection layers. Actual prepared coordinates instantiate the existing
geometric trace theorem using derived manual arithmetic laws. -/
namespace Cryptopals.SchoofPreparedAttemptMeaning

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPointRuntime SchoofPointSchedules
open SchoofPreparedStartContracts SchoofPreparedAttemptWork SchoofCandidateListWork
open SchoofPointExceptionValues SchoofPairPowerMeaning SchoofProjectiveScale QuadraticTwistCount

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem after_failed_query (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) (point : Point) (value : Value)
    (failed : afterReference ctx field ell a prepared point=.error value) : uncached ctx value=none := by
  cases observedImages : SchoofPreparedFrobeniusFrame.signedReference ctx field prepared.root with
  | none => simp only [afterReference,observedImages] at failed; cases failed
  | some images =>
      cases trace : SchoofPointTraceWork.traceReference ctx [a] field.toNat ell point images.1 images.2 with
      | error coordinate =>
          have same : coordinate=value := by
            have errorSame : (Except.error coordinate : Except Value Result)=.error value := by
              simpa only [afterReference,observedImages,SchoofPointTraceWork.selectionReference,trace,Except.bind] using failed
            exact Except.error.inj errorSame
          subst value
          exact failed_query (manualArithmetic ctx)
            (SchoofIntegerExceptions.traceScan (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx [a])
              field.toNat ell point images.1 images.2) coordinate trace
      | ok values =>
          simp only [afterReference,observedImages,SchoofPointTraceWork.selectionReference,trace,Except.bind] at failed
          cases failed

theorem execute_failed_query (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell fieldBits indexBits : Nat)
    (fieldBound : field.natAbs.size≤fieldBits) (indexBound : ell.size≤ indexBits)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) (value : Value)
    (failed : (SchoofPreparedAttemptWork.execute ctx field ell a root).result=.error value) : uncached ctx value=none := by
  have erased := (execute_closed ctx wide field ell fieldBits indexBits fieldBound indexBound a aBound root rootBound).1.symm.trans failed
  let prepared := initializeValues ctx a root
  change (if prepared.accepted then afterReference ctx field ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root)
    else .ok .initializationRejected)=.error value at erased
  split at erased
  · exact after_failed_query ctx field ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root) value erased
  · cases erased

variable {K : Type*} [Field K] [DecidableEq K]

omit [DecidableEq K] in
theorem point_reference_at (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (modulusRoot : (denote p (ctx.initial++[1])).eval₂ hom x=0)
    (root : Option (List Int)) (rootMeaning : ∀ raw, root=some raw → polyAt p hom x raw=y) :
    SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) (SchoofPreparedPointReads.pointReference ctx root)=⟨x,y,1⟩ := by
  have first : evaluatePair p hom x y (SchoofCubicCacheWork.manual p ctx.initial [0,1],[])=x := by
    rw [SchoofPointFieldLaws.coefficient_at ctx hom x y modulusRoot]
    simp [polyAt,denote,castCoefficients,SchoofTorsionRing.fromCoefficients_cons,SchoofTorsionRing.fromCoefficients_empty]
  cases root with
  | none =>
      apply SchoofProjective.Point.ext
      · exact first
      · change evaluatePair p hom x y ([],[1])=y
        simp [evaluatePair,polyAt,denote,castCoefficients,SchoofTorsionRing.fromCoefficients_cons,SchoofTorsionRing.fromCoefficients_empty]
      · exact one_at p hom x y
  | some raw =>
      apply SchoofProjective.Point.ext
      · exact first
      · exact (SchoofPointFieldLaws.coefficient_at ctx hom x y modulusRoot raw).trans (rootMeaning raw rfl)
      · exact one_at p hom x y

omit [DecidableEq K] in
theorem initialized_root_at (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (modulusRoot : (denote p (ctx.initial++[1])).eval₂ hom x=0) (a : Int)
    (root : Option (List Int)) (rootMeaning : ∀ raw, root=some raw → polyAt p hom x raw=y)
    (stored : List Int) (found : (initializeValues ctx a root).root=some stored) :
    polyAt p hom x stored=y :=
  SchoofConstructedFrobeniusWork.prepared_root_meaning ctx.csharp p hom x y ctx.initial ctx.cubic ctx.initialValid
    modulusRoot a root rootMeaning stored found

omit [DecidableEq K] in
theorem constructed_root_iff (csharp : Bool) (within : p<2^height) (original cubic : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (positive : 0<original.length)
    (originalBound : Bounded height width (original++[lead])) (cubicBound : Bounded height width cubic)
    (hom : ZMod p →+* K) (x : K) :
    (denote p ((context csharp within original cubic lead nonzero positive originalBound cubicBound).initial++[1])).eval₂ hom x=0 ↔
      (denote p (original++[lead])).eval₂ hom x=0 := by
  rw [context_encoding]
  exact SchoofModulusConstructionWork.output_root_iff csharp p hom x original lead nonzero

variable [CharP K p]

theorem trace_reference_singleton (ctx : Context p height width) (hom : ZMod p →+* K) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic] (x y : K)
    (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y)
    (modulusRoot : (denote p (ctx.initial++[1])).eval₂ hom x=0)
    (root : Option (List Int)) (rootMeaning : ∀ raw, root=some raw → polyAt p hom x raw=y)
    (odd : p%2=1) (curve : y*y=polyAt p hom x ctx.cubic) (twoNonzero : (2 : K)≠0)
    (ell actual : Nat) (pointOrder : addOrderOf (WeierstrassCurve.Affine.Point.some x y onCurve)=ell)
    (actualBound : actual<ell)
    (traceEquation : SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
      (SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p (WeierstrassCurve.Affine.Point.some x y onCurve))+
        p • WeierstrassCurve.Affine.Point.some x y onCurve=
      actual • SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p (WeierstrassCurve.Affine.Point.some x y onCurve))
    (results : List Nat)
    (returned : SchoofPointTraceWork.traceReference ctx [a] p ell (SchoofPreparedPointReads.pointReference ctx root)
      (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic root).1
      (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic root).2=.ok results) : results=[actual] := by
  have aMeaning : evaluatePair p hom x y (SchoofPointDoubleWork.coefficient ctx [a])=(a : K) := by
    rw [SchoofPointDoubleWork.coefficient,SchoofPointFieldLaws.coefficient_at ctx hom x y modulusRoot]
    simp [polyAt,denote,castCoefficients,SchoofTorsionRing.fromCoefficients_cons,
      SchoofTorsionRing.fromCoefficients_empty]
    calc
      (a : Polynomial (ZMod p)).eval₂ hom x=(C (a : ZMod p)).eval₂ hom x :=
        congrArg (fun value : Polynomial (ZMod p) => value.eval₂ hom x) (C_eq_intCast a).symm
      _ = hom (a : ZMod p) := eval₂_C hom x
      _ = (a : K) := map_intCast hom a
  let : (shortCurve (evaluatePair p hom x y (SchoofPointDoubleWork.coefficient ctx [a])) (b : K)).IsElliptic := by
    rw [aMeaning]
    infer_instance
  have scan := SchoofIntegerTraceRecovery.successful_traceScan_singleton (manualArithmetic ctx) (evaluatePair p hom x y)
    (SchoofPointFieldLaws.laws ctx hom x y modulusRoot curve) (SchoofPointDoubleWork.coefficient ctx [a]) (b : K)
    twoNonzero p ell actual
  rw [aMeaning] at scan
  have initial := point_reference_at ctx hom x y modulusRoot root rootMeaning
  have images := SchoofFrobeniusWorkMeaning.manual_meaning p p hom x y ctx.initial ctx.cubic ctx.initialValid modulusRoot root rootMeaning odd curve
  have imageOrder : addOrderOf (decoded (frobeniusCertified a b p x y onCurve))=ell := by
    rw [decoded_frobeniusCertified,SchoofTraceCRT.add_order_preserved_by_injective_map
      (SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p)
      (SchoofFrobeniusPoint.shortCurveFrobenius_injective (K := K) a b p),decoded_affineCertified]
    exact pointOrder
  have optionReturned := congrArg Except.toOption returned
  change (toExcept (SchoofIntegerExceptions.traceScan (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx [a])
    p ell (SchoofPreparedPointReads.pointReference ctx root) (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic root).1
      (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic root).2)).toOption=some results at optionReturned
  rw [erase_result,SchoofIntegerExceptions.erase_traceScan] at optionReturned
  apply scan (SchoofPreparedPointReads.pointReference ctx root)
    (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic root).1
    (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic root).2
    (affineCertified (a : K) (b : K) x y onCurve) (frobeniusCertified a b p x y onCurve)
    (frobeniusTwiceCertified a b p x y onCurve) initial images.1 images.2 _ imageOrder actualBound _ results optionReturned
  · simpa only [decoded_affineCertified] using pointOrder
  · simpa only [decoded_frobeniusTwiceCertified,decoded_frobeniusCertified,decoded_affineCertified] using traceEquation

end Cryptopals.SchoofPreparedAttemptMeaning
