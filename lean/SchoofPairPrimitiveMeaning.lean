import SchoofPairScaleWork
import SchoofPairNormWork
import SchoofPairPowerMeaning

set_option autoImplicit false

/-! Rootwise field meaning of every remaining pair primitive. All costs
are carried separately; these identities cover either valid ordinate sign. -/
namespace Cryptopals.SchoofPairPrimitiveMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofCubicCacheWork SchoofPairPowerMeaning

variable {K : Type*} [Field K]

theorem negative_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K) (value : List Int) :
    polyAt p hom x (sourceIntegerNeg p value)= -polyAt p hom x value := by
  unfold polyAt SchoofFixedCanonicalArrays.denote
  rw [sourceIntegerNeg_correct,eval₂_neg]

theorem add_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : (SchoofFixedCanonicalArrays.denote p (initial++[1])).eval₂ hom x=0)
    (left right : SchoofPairProductWork.Value) (state : State) (correct : Correct p initial cubic state) :
    evaluatePair p hom x y (SchoofPairLinearWork.addStep csharp p initial left right state).value=
      evaluatePair p hom x y left+evaluatePair p hom x y right := by
  rw [SchoofPairLinearWork.add_manual csharp p initial cubic initialValid left right state correct]
  unfold SchoofPairLinearWork.manualAdd evaluatePair
  simp only [sum_at p hom x initial initialValid root]
  ring

theorem neg_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (value : SchoofPairProductWork.Value) (state : State) (normalized : SchoofPairLinearWork.Normalized p value) :
    evaluatePair p hom x y (SchoofPairLinearWork.negStep csharp p value state).value=
      -evaluatePair p hom x y value := by
  rw [SchoofPairLinearWork.neg_manual csharp p (Fact.out : Nat.Prime p).pos value state normalized]
  unfold evaluatePair
  simp only [negative_at]
  ring

theorem sub_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : (SchoofFixedCanonicalArrays.denote p (initial++[1])).eval₂ hom x=0)
    (left right : SchoofPairProductWork.Value) (state : State)
    (normalized : SchoofPairLinearWork.Normalized p right) (correct : Correct p initial cubic state) :
    evaluatePair p hom x y (SchoofPairLinearWork.subStep csharp p initial left right state).value=
      evaluatePair p hom x y left-evaluatePair p hom x y right := by
  change evaluatePair p hom x y (SchoofPairLinearWork.addStep csharp p initial left
    (SchoofPairLinearWork.negStep csharp p right state).value state).value=_
  rw [add_at csharp p hom x y initial cubic initialValid root left _ state correct,
    neg_at csharp p hom x y right state normalized]
  ring

theorem constant_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K) (scalar : Int) :
    evaluatePair p hom x y (SchoofPairScaleWork.constant p scalar)=(scalar:K) := by
  simp [evaluatePair,polyAt,SchoofFixedCanonicalArrays.denote,SchoofPairScaleWork.constant,
    castCoefficients,fromCoefficients_cons,fromCoefficients_empty]
  exact map_intCast (Polynomial.eval₂RingHom hom x) scalar

theorem scale_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : (SchoofFixedCanonicalArrays.denote p (initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x cubic) (value : SchoofPairProductWork.Value) (scalar : Int)
    (state : State) (correct : Correct p initial cubic state) :
    evaluatePair p hom x y (SchoofPairScaleWork.step csharp p initial cubic value scalar state).value=
      (scalar:K)*evaluatePair p hom x y value := by
  change evaluatePair p hom x y (SchoofPairProductWork.step csharp p initial cubic value
    (SchoofPairScaleWork.constant p scalar) state).value=_
  rw [step_at csharp p hom x y initial cubic initialValid root curve value _ state correct,constant_at]
  exact mul_comm _ _

theorem manual_norm_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : (SchoofFixedCanonicalArrays.denote p (initial++[1])).eval₂ hom x=0)
    (value : SchoofPairProductWork.Value) :
    polyAt p hom x (SchoofPairNormWork.manual p initial cubic value)=
      (polyAt p hom x value.1)^2-(polyAt p hom x value.2)^2*polyAt p hom x cubic := by
  unfold SchoofPairNormWork.manual
  rw [sum_at p hom x initial initialValid root,negative_at]
  simp only [product_at p hom x initial initialValid root,cubic_at p hom x initial cubic initialValid root]
  ring

theorem norm_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : (SchoofFixedCanonicalArrays.denote p (initial++[1])).eval₂ hom x=0)
    (value : SchoofPairProductWork.Value) (state : State) (correct : Correct p initial cubic state) :
    polyAt p hom x (SchoofPairNormWork.step csharp p initial cubic value state).value=
      (polyAt p hom x value.1)^2-(polyAt p hom x value.2)^2*polyAt p hom x cubic := by
  rw [SchoofPairNormWork.value_manual csharp p initial cubic initialValid value state correct]
  exact manual_norm_at p hom x initial cubic initialValid root value

end Cryptopals.SchoofPairPrimitiveMeaning
