import SchoofCompleteAttemptCorrectness
import SchoofRetainedRetryStep
import SchoofSourceRetry

set_option autoImplicit false

/-! A retained prepared visit has the same exact torsion/Frobenius trace
property as a fresh visit, without repeating initialization. Nonempty
geometric components supply the point needed to rule out rejected or
ambiguous terminal answers. Only mathematical geometry is a premise. -/
namespace Cryptopals.SchoofRetainedLeafCorrectness

open Polynomial SchoofFixedCanonicalArrays SchoofPointRuntime SchoofPreparedAttemptWork
open SchoofPreparedAttemptMeaning SchoofPreparedRootTransport SchoofPairPowerMeaning
open SchoofWholeNormSplitWork SchoofRetryNodeDomain SchoofCandidateListWork QuadraticTwistCount

variable {p height width : Nat} [Fact (Nat.Prime p)]
variable {K : Type} [Field K] [DecidableEq K] [CharP K p]

theorem reference_correct (ctx : Context p height width) (hom : ZMod p →+* K) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic] (prepared : Prepared) (x y : K)
    (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y)
    (modulusRoot : (denote p (ctx.initial++[1])).eval₂ hom x=0)
    (rootMeaning : ∀ raw, prepared.root=some raw → polyAt p hom x raw=y)
    (odd : p%2=1) (curve : y*y=polyAt p hom x ctx.cubic) (twoNonzero : (2 : K)≠0)
    (ell actual : Nat) (pointOrder : addOrderOf (WeierstrassCurve.Affine.Point.some x y onCurve)=ell)
    (actualBound : actual<ell)
    (traceEquation : SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
      (SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p (WeierstrassCurve.Affine.Point.some x y onCurve))+
        p • WeierstrassCurve.Affine.Point.some x y onCurve=
      actual • SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p (WeierstrassCurve.Affine.Point.some x y onCurve)) :
    (∃ value, afterReference ctx (p : Int) ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root)=.error value) ∨
      afterReference ctx (p : Int) ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root)=.ok (.selected (.unique actual)) := by
  have oddInt : (p : Int)%2=1 := by exact_mod_cast odd
  have accepted : 0≤(p : Int) ∧ (p : Int)%2=1 := ⟨Int.natCast_nonneg p,oddInt⟩
  have images : SchoofPreparedFrobeniusFrame.signedReference ctx (p : Int) prepared.root=
      some (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic prepared.root) := by
    simp only [SchoofPreparedFrobeniusFrame.signedReference,ite_eq_left accepted,Int.toNat_natCast]
  cases observed : SchoofPointTraceWork.traceReference ctx [a] p ell (SchoofPreparedPointReads.pointReference ctx prepared.root)
      (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic prepared.root).1
      (SchoofFrobeniusWorkMeaning.manual p p ctx.initial ctx.cubic prepared.root).2 with
  | error value =>
      left
      exact ⟨value,by simp only [afterReference,images,Int.toNat_natCast,SchoofPointTraceWork.selectionReference,observed,Except.bind]⟩
  | ok values =>
      have unique := trace_reference_singleton ctx hom a b x y onCurve modulusRoot prepared.root rootMeaning odd curve twoNonzero
        ell actual pointOrder actualBound traceEquation values observed
      right
      simp only [afterReference,images,Int.toNat_natCast,SchoofPointTraceWork.selectionReference,observed,Except.bind,unique,select]

variable [IsAlgClosed K]

theorem visit_return_unique (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) (hom : ZMod p →+* K) (baseCurve : List Int) (b : Int)
    [(shortCurve (input.a : K) (b : K)).IsElliptic] (original : Polynomial (ZMod p))
    (cubic : child.context.cubic=baseCurve)
    (valid : SchoofComponentInvariant.Valid original (denote p baseCurve) (component child.context child.prepared.root))
    (field : input.field=(p : Int)) (odd : p%2=1) (twoNonzero : (2 : K)≠0)
    (actual : Nat) (actualBound : actual< input.ell)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve input.a b input.ell actual)
    (answer : Result) (returned : (SchoofRetainedRetryStep.visit origin input child).result=.ok answer) :
    answer=.selected (.unique actual) := by
  obtain ⟨x,y,point⟩ := SchoofComponentInvariant.geometric_nonempty hom original (denote p baseCurve) _ valid
  have originalRoot : original.eval₂ hom x=0 := by
    obtain ⟨other,equation⟩ := valid.divides
    rw [equation,eval₂_mul,point.1,zero_mul]
  obtain ⟨onCurve,order,equation⟩ := geometry x y originalRoot point.2.1
  have localPoint : (component child.context child.prepared.root).compatibleOver hom (denote p child.context.cubic) x y := by
    rw [cubic]
    exact point
  have curve : y*y=polyAt p hom x child.context.cubic := by simpa only [polyAt,pow_two] using localPoint.2.1
  have meaning := SchoofConstructedCoverage.root_meaning child.context child.prepared.root hom x y localPoint
  have erased := (SchoofRetainedAttemptWork.erasure child.context (SchoofRetainedRetryStep.rebase origin child.context input) child.prepared
    good.built.1 ⟨child.prepared.state,[]⟩ good.built.1.valid).symm.trans returned
  change afterReference child.context input.field input.ell input.a child.prepared (SchoofPreparedPointReads.pointReference child.context child.prepared.root)=.ok answer at erased
  rw [field] at erased
  rcases reference_correct child.context hom input.a b child.prepared x y onCurve localPoint.1 meaning odd curve twoNonzero input.ell actual order actualBound equation with failed|unique
  · obtain ⟨value,failed⟩ := failed
    have impossible := erased.symm.trans failed
    cases impossible
  · exact Except.ok.inj (erased.symm.trans unique)

theorem finished_unique (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) (hom : ZMod p →+* K) (baseCurve : List Int) (b : Int)
    [(shortCurve (input.a : K) (b : K)).IsElliptic] (original : Polynomial (ZMod p))
    (cubic : child.context.cubic=baseCurve)
    (valid : SchoofComponentInvariant.Valid original (denote p baseCurve) (component child.context child.prepared.root))
    (field : input.field=(p : Int)) (odd : p%2=1) (twoNonzero : (2 : K)≠0)
    (actual : Nat) (actualBound : actual< input.ell)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve input.a b input.ell actual)
    (answer : Result) (state : Runtime) (cost allowance : Nat) (bounded : ResultGood input.ell answer)
    (paid : cost+statePotential child.context state≤allowance+childPotential child)
    (selected : SchoofRetainedRetryStep.execute origin input child good=.finished answer state cost allowance bounded paid) :
    answer=.selected (.unique actual) :=
  visit_return_unique origin input child good hom baseCurve b original cubic valid field odd twoNonzero actual actualBound geometry answer
    (SchoofRetainedRetryStep.finished_result origin input child good answer state cost allowance bounded paid selected)

end Cryptopals.SchoofRetainedLeafCorrectness
