import SEAElkiesRetainedImageMeaning
import SEAElkiesScanEigenvalue

set_option autoImplicit false
set_option Elab.async false

/-! The actual successful retained visit supplies the signed eigenvalue
and curve trace. Its seed/image meanings and valid outgoing frame are
derived, while prime order comes from executed fresh membership. -/
namespace Cryptopals.SEAElkiesLeafTraceMeaning

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofRetryNodeDomain
open SchoofPreparedRootTransport SchoofFixedCanonicalArrays SchoofPairPowerMeaning
open SEAElkiesConstructorProvenance SEAElkiesRetainedRetryStep
open SEAElkiesScanGroupMeaning SchoofProjectiveScale QuadraticTwistCount

variable {p height width : Nat} [Fact (Nat.Prime p)]
variable {K : Type*} [Field K] [DecidableEq K] [Algebra (ZMod p) K] [CharP K p]

attribute [local irreducible] SEAElkiesRetainedImageWork.execute SEAElkiesScanSelection.execute

omit [DecidableEq K] [CharP K p] in
theorem coefficient_at (a : Int) (x : K) :
    polyAt p (algebraMap (ZMod p) K) x [a]=(a : K) := by
  simp [polyAt,denote,SchoofIntBridge.castCoefficients,
    SchoofTorsionRing.fromCoefficients_cons,SchoofTorsionRing.fromCoefficients_empty]
  exact map_intCast (Polynomial.eval₂RingHom (algebraMap (ZMod p) K) x) a

theorem eigenvalue (origin : Context p height width) (input : Inputs origin)
    (child : Child p height width) (good : Good child) (ready : Ready child) (a b : Int) (a_eq : input.a=a)
    [(shortCurve (a : K) (b : K)).IsElliptic]
    (membership : (SEAFreshMembershipWork.compute child.context.csharp p a b input.ell (some input.kernelLow)).result=some true)
    (x y : K) (point : (component child.context child.prepared.root).compatibleOver (algebraMap (ZMod p) K) (denote p child.context.cubic) x y)
    (kernelRoot : (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p (SEAKernelGcdRawFinish.kernel input.kernelLow))).eval₂ (algebraMap (ZMod p) K) x=0)
    (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y) (value : Nat)
    (returned : (visit origin input child).result=.ok (some value)) :
    SchoofFrobeniusPoint.shortCurveFrobenius a b p (WeierstrassCurve.Affine.Point.some x y onCurve)=
      value • WeierstrassCurve.Affine.Point.some x y onCurve := by
  let ctx := child.context
  let state : Runtime := ⟨child.prepared.state,[]⟩
  let frame := SEAElkiesRetainedImageWork.execute ctx child.prepared state
  have points := SEAElkiesRetainedImageWork.frame_good ctx input.wide child.prepared good.built.1 state good.built.1.valid
  have valid := SEAElkiesRetainedImageWork.runtime_valid ctx input.wide child.prepared good.built.1 state good.built.1.valid
  have meaning := SEAElkiesRetainedImageMeaning.frame_at (algebraMap (ZMod p) K) x y child good ready point
  have curve : y*y=polyAt p (algebraMap (ZMod p) K) x ctx.cubic := by simpa only [pow_two,polyAt] using point.2.1
  have coefficient : polyAt p (algebraMap (ZMod p) K) x [input.a]=(a : K) := by rw [a_eq]; exact coefficient_at a x
  have two : (2 : K)≠0 := by
    intro zero
    apply good.two
    apply (algebraMap (ZMod p) K).injective
    simpa only [map_ofNat,map_zero] using zero
  change (SEAElkiesScanSelection.execute ctx input.ell input.kernelLow input.kernelLead [input.a]
    frame.value.2 frame.value.1 frame.state).result=.ok (some value) at returned
  have actual := SEAElkiesScanEigenvalue.membership_eigenvalue ctx (algebraMap (ZMod p) K) x y a b two
    point.1 curve input.ell input.kernelLow input.kernelLead [input.a] input.aBound coefficient input.kernelLow membership kernelRoot onCurve
    frame.value.2 frame.value.1 points.2 points.1 (frobeniusCertified a b p x y onCurve) meaning.2 meaning.1 frame.state valid value returned
  simpa only [decoded_frobeniusCertified,decoded_affineCertified] using actual

theorem trace (origin : Context p height width) (input : Inputs origin) [Fact (Nat.Prime input.ell)]
    (child : Child p height width) (good : Good child) (ready : Ready child) (a b : Int) (a_eq : input.a=a)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic] [(shortCurve (a : K) (b : K)).IsElliptic]
    (membership : (SEAFreshMembershipWork.compute child.context.csharp p a b input.ell (some input.kernelLow)).result=some true)
    (x y : K) (point : (component child.context child.prepared.root).compatibleOver (algebraMap (ZMod p) K) (denote p child.context.cubic) x y)
    (kernelRoot : (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p (SEAKernelGcdRawFinish.kernel input.kernelLow))).eval₂ (algebraMap (ZMod p) K) x=0)
    (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y) (value : Nat)
    (returned : (visit origin input child).result=.ok (some value)) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod input.ell)=
      (value : ZMod input.ell)+(p : ZMod input.ell)/(value : ZMod input.ell) := by
  let ctx := child.context
  let state : Runtime := ⟨child.prepared.state,[]⟩
  let frame := SEAElkiesRetainedImageWork.execute ctx child.prepared state
  have points := SEAElkiesRetainedImageWork.frame_good ctx input.wide child.prepared good.built.1 state good.built.1.valid
  have valid := SEAElkiesRetainedImageWork.runtime_valid ctx input.wide child.prepared good.built.1 state good.built.1.valid
  have meaning := SEAElkiesRetainedImageMeaning.frame_at (algebraMap (ZMod p) K) x y child good ready point
  have curve : y*y=polyAt p (algebraMap (ZMod p) K) x ctx.cubic := by simpa only [pow_two,polyAt] using point.2.1
  have coefficient : polyAt p (algebraMap (ZMod p) K) x [input.a]=(a : K) := by rw [a_eq]; exact coefficient_at a x
  change (SEAElkiesScanSelection.execute ctx input.ell input.kernelLow input.kernelLead [input.a]
    frame.value.2 frame.value.1 frame.state).result=.ok (some value) at returned
  exact SEAElkiesScanEigenvalue.membership_trace ctx x y a b point.1 curve input.ell input.kernelLow input.kernelLead [input.a]
    input.aBound coefficient input.kernelLow membership kernelRoot onCurve frame.value.2 frame.value.1 points.2 points.1
    meaning.2 meaning.1 frame.state valid value returned

end Cryptopals.SEAElkiesLeafTraceMeaning
