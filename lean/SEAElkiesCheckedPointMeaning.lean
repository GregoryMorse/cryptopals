import SEAElkiesReadyRetryGeometry
import SEAElkiesLeafTraceMeaning
import SEAElkiesCheckedMembership

set_option autoImplicit false
set_option Elab.async false

/-! An actually returned public wrapper gives the signed eigenvalue at
every geometric point of its original raw kernel. All guard, constructor,
leaf, membership and retained-image premises are derived from that run. -/
namespace Cryptopals.SEAElkiesCheckedPointMeaning

open Polynomial SchoofPointRuntime SchoofFixedCanonicalArrays SchoofPreparedRootTransport
open SEAElkiesInitialDomain SEAElkiesOriginalImageInputs SEAElkiesConstructorProvenance
open SEAElkiesEagerTreeWork SEAElkiesRetainedRetryStep QuadraticTwistCount

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (kernel : List Int)
variable (value : Nat) (returned : (SEAElkiesCheckedWork.compute csharp p a b ell kernel).result=some (some value))

theorem initial_compatible {K : Type*} [Field K] [Algebra (ZMod p) K]
    (low : List Int) (positive : 0 < low.length) (x y : K)
    (root : (SEAKernelGcdMeaning.parent p low).eval₂ (algebraMap (ZMod p) K) x=0)
    (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y) :
    (component (context csharp p a b low positive) (child csharp p a b low positive).prepared.root).compatibleOver
      (algebraMap (ZMod p) K) (denote p (context csharp p a b low positive).cubic) x y := by
  unfold component SchoofSplitTermination.RuntimeComponent.compatibleOver
  rw [unsigned]
  dsimp only [Option.map_none]
  rw [normalized_polynomial]
  refine ⟨root,?_,trivial⟩
  have equation := onCurve.1
  rw [(shortCurve (a : K) (b : K)).equation_iff] at equation
  have evaluated := SEAElkiesConstructedImageWork.cubic_at p (algebraMap (ZMod p) K) x a b
  unfold SchoofPairPowerMeaning.polyAt at evaluated
  change y^2=(denote p (SEAElkiesOriginalImageInputs.cubic a b)).eval₂ (algebraMap (ZMod p) K) x
  rw [evaluated]
  simpa only [map_intCast] using (show y^2=x^3+(a : K)*x+(b : K) from by simpa [shortCurve] using equation)

include value returned

theorem eigenvalue_at {K : Type*} [Field K] [DecidableEq K] [Algebra (ZMod p) K] [CharP K p]
    [(shortCurve (a : K) (b : K)).IsElliptic] (x y : K)
    (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y)
    (root : (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p kernel)).eval₂
      (algebraMap (ZMod p) K) x=0) :
    SchoofFrobeniusPoint.shortCurveFrobenius a b p (WeierstrassCurve.Affine.Point.some x y onCurve)=
      value • WeierstrassCurve.Affine.Point.some x y onCurve := by
  obtain ⟨field,level,positive,tail⟩ := SEAElkiesCheckedWork.returned_tail csharp p a b ell kernel value returned
  obtain ⟨screens,_,scan,membership⟩ := (SEAElkiesCheckedTail.returned_iff csharp p a b ell kernel.dropLast field level positive value).mp tail
  let ctx := context csharp p a b kernel.dropLast positive
  let input := inputs csharp p a b kernel.dropLast ell level positive
  let initial := node csharp p a b kernel.dropLast positive field screens
  have shape := (SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel value returned).2.2
  have encoding := SEAElkiesCheckedGuards.shape_encoding ell kernel shape
  have originalRoot : (SEAKernelGcdMeaning.parent p kernel.dropLast).eval₂ (algebraMap (ZMod p) K) x=0 := by
    simpa only [SEAKernelGcdMeaning.parent,SEAKernelGcdRawFinish.kernel,encoding] using root
  have point := initial_compatible csharp p a b kernel.dropLast positive x y originalRoot onCurve
  change (SEAElkiesEagerRetryWork.execute ctx input initial).answer=some value at scan
  obtain ⟨leaf,actual,leafPoint,leafReady,host,_,_⟩ := SEAElkiesReadyRetryGeometry.returned_leaf ctx input
    (algebraMap (ZMod p) K) initial (initial_ready csharp a b kernel.dropLast positive) value x y scan point
  have member : (SEAFreshMembershipWork.compute leaf.val.context.csharp p a b ell (some kernel.dropLast)).result=some true := by
    rw [host]
    exact membership
  exact SEAElkiesLeafTraceMeaning.eigenvalue ctx input leaf.val leaf.property leafReady a b rfl member x y leafPoint
    originalRoot onCurve value actual

end Cryptopals.SEAElkiesCheckedPointMeaning
