import SchoofPreparedAttemptMeaning

set_option autoImplicit false

/-! The complete initialized attempt cannot return a wrong or ambiguous
trace on its genuine torsion/Frobenius domain. It either returns the exact
trace or requests an exact split. Successful preparation or execution is
not a premise. Retry termination and its complete cost are separate. -/
namespace Cryptopals.SchoofCompleteAttemptCorrectness

open Polynomial SchoofIntBridge SchoofFixedCanonicalArrays SchoofSignedProductWork
open SchoofPointRuntime SchoofPreparedStartContracts SchoofPreparedAttemptWork
open SchoofPreparedAttemptMeaning SchoofPairPowerMeaning SchoofCandidateListWork QuadraticTwistCount

variable {p height width : Nat} [Fact (Nat.Prime p)]
variable {K : Type*} [Field K] [DecidableEq K] [CharP K p]

theorem reference_correct (ctx : Context p height width) (hom : ZMod p →+* K) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic] (x y : K)
    (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y)
    (modulusRoot : (denote p (ctx.initial++[1])).eval₂ hom x=0)
    (root : Option (List Int)) (rootMeaning : ∀ raw, root=some raw → polyAt p hom x raw=y)
    (rootLaw : ∀ raw, root=some raw → SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic raw)
    (odd : p%2=1) (curve : y*y=polyAt p hom x ctx.cubic) (twoNonzero : (2 : K)≠0)
    (ell actual : Nat) (pointOrder : addOrderOf (WeierstrassCurve.Affine.Point.some x y onCurve)=ell)
    (actualBound : actual<ell)
    (traceEquation : SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
      (SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p (WeierstrassCurve.Affine.Point.some x y onCurve))+
        p • WeierstrassCurve.Affine.Point.some x y onCurve=
      actual • SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p (WeierstrassCurve.Affine.Point.some x y onCurve)) :
    (∃ coordinate, reference ctx (p : Int) ell a root=.error coordinate) ∨
      reference ctx (p : Int) ell a root=.ok (.selected (.unique actual)) := by
  let prepared := initializeValues ctx a root
  have accepted : prepared.accepted=true :=
    (SchoofConstructedPointAttempt.initialization_guard_iff ctx a root).mpr (Or.inr rootLaw)
  have oddInt : (p : Int)%2=1 := by exact_mod_cast odd
  have fieldAccepted : 0≤(p : Int) ∧ (p : Int)%2=1 := ⟨Int.natCast_nonneg p,oddInt⟩
  have images : SchoofPreparedFrobeniusFrame.signedReference ctx (p : Int) prepared.root=
      some (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic prepared.root) := by
    simp only [SchoofPreparedFrobeniusFrame.signedReference,ite_eq_left fieldAccepted,Int.toNat_natCast]
  have storedMeaning : ∀ raw, prepared.root=some raw → polyAt p hom x raw=y :=
    initialized_root_at ctx hom x y modulusRoot a root rootMeaning
  cases returned : SchoofPointTraceWork.traceReference ctx [a] p ell (SchoofPreparedPointReads.pointReference ctx prepared.root)
      (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic prepared.root).1
      (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic prepared.root).2 with
  | error coordinate =>
      left
      refine ⟨coordinate,?_⟩
      simp only [reference,show initializeValues ctx a root=prepared from rfl,ite_eq_left accepted,afterReference,
        images,Int.toNat_natCast,SchoofPointTraceWork.selectionReference,returned,Except.bind]
  | ok values =>
      have unique := trace_reference_singleton ctx hom a b x y onCurve modulusRoot prepared.root storedMeaning
        odd curve twoNonzero ell actual pointOrder actualBound traceEquation values returned
      right
      simp only [reference,show initializeValues ctx a root=prepared from rfl,ite_eq_left accepted,afterReference,
        images,Int.toNat_natCast,SchoofPointTraceWork.selectionReference,returned,Except.bind,unique,select]

theorem execute_correct (ctx : Context p height width) (wide : 2≤width) (hom : ZMod p →+* K) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic] (aBound : a.natAbs.size≤height) (x y : K)
    (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y)
    (modulusRoot : (denote p (ctx.initial++[1])).eval₂ hom x=0)
    (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → Bounded height width raw)
    (rootMeaning : ∀ raw, root=some raw → polyAt p hom x raw=y)
    (rootLaw : ∀ raw, root=some raw → SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic raw)
    (odd : p%2=1) (curve : y*y=polyAt p hom x ctx.cubic) (twoNonzero : (2 : K)≠0)
    (ell actual : Nat) (pointOrder : addOrderOf (WeierstrassCurve.Affine.Point.some x y onCurve)=ell)
    (actualBound : actual<ell)
    (traceEquation : SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
      (SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p (WeierstrassCurve.Affine.Point.some x y onCurve))+
        p • WeierstrassCurve.Affine.Point.some x y onCurve=
      actual • SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p (WeierstrassCurve.Affine.Point.some x y onCurve)) :
    (∃ coordinate, (SchoofPreparedAttemptWork.execute ctx (p : Int) ell a root).result=.error coordinate ∧ uncached ctx coordinate=none) ∨
      (SchoofPreparedAttemptWork.execute ctx (p : Int) ell a root).result=.ok (.selected (.unique actual)) := by
  have result := execute_closed ctx wide (p : Int) ell p.size ell.size (by simp) le_rfl a aBound root rootBound
  rcases reference_correct ctx hom a b x y onCurve modulusRoot root rootMeaning rootLaw odd curve twoNonzero
    ell actual pointOrder actualBound traceEquation with split|returned
  · obtain ⟨coordinate,failed⟩ := split
    have observed := result.1.trans failed
    exact Or.inl ⟨coordinate,observed,execute_failed_query ctx wide (p : Int) ell p.size ell.size
      (by simp) le_rfl a aBound root rootBound coordinate observed⟩
  · exact Or.inr (result.1.trans returned)

end Cryptopals.SchoofCompleteAttemptCorrectness
