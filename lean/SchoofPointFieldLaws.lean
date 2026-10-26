import SchoofPointSchedules
import SchoofUnitCacheMeaning

set_option autoImplicit false

/-! The manual coordinate interface satisfies every projective field law
at each compatible modulus root and either cubic ordinate. These laws are
derived from the actual reduction/norm algorithms, never supplied as an
unproved arithmetic interface. -/
namespace Cryptopals.SchoofPointFieldLaws

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofTorsionRing
open SchoofPairPowerMeaning SchoofPairPrimitiveMeaning SchoofPointRuntime
open SchoofPointSchedules

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]
variable {K : Type*} [Field K]

theorem uncached_true_iff (ctx : Context p height width) (value : Value) :
    uncached ctx value=some true ↔ value=([],[]) := by
  classical
  by_cases zero : value=([],[])
  · subst value
    simp only [uncached,↓reduceIte]
  · simp only [uncached,ite_eq_right zero]
    split <;> simp only [Option.some.injEq,Bool.false_eq_true,reduceCtorEq,zero]

theorem uncached_false_nonzero (ctx : Context p height width) (value : Value)
    (returned : uncached ctx value=some false) : value≠([],[]) := by
  intro zero
  have trueReply := (uncached_true_iff ctx value).mpr zero
  rw [trueReply] at returned
  cases returned

theorem uncached_sound (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x ctx.cubic) (value : Value) (result : Bool)
    (returned : uncached ctx value=some result) :
    evaluatePair p hom x y value=0 ↔ result=true := by
  have same := reference_uncached ctx value [] (by simp)
  exact SchoofUnitCacheMeaning.reference_sound p height width hom x y ctx.initial ctx.cubic
    ctx.initialValid root curve value [] (SchoofUnitCacheInvariantWork.empty p height width ctx.initial ctx.cubic)
    result (same.trans returned)

theorem manual_add_at (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (left right : Value) :
    evaluatePair p hom x y ((manualArithmetic ctx).add left right)=
      evaluatePair p hom x y left+evaluatePair p hom x y right := by
  change evaluatePair p hom x y (SchoofPairLinearWork.manualAdd p ctx.initial left right)=_
  unfold SchoofPairLinearWork.manualAdd evaluatePair
  simp only [sum_at p hom x ctx.initial ctx.initialValid root]
  ring

theorem manual_neg_at (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K) (value : Value) :
    evaluatePair p hom x y ((manualArithmetic ctx).neg value)= -evaluatePair p hom x y value := by
  change polyAt p hom x (sourceIntegerNeg p value.1)+polyAt p hom x (sourceIntegerNeg p value.2)*y=_
  simp only [negative_at,evaluatePair]
  ring

theorem manual_scale_at (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x ctx.cubic) (value : Value) (scalar : Nat) :
    evaluatePair p hom x y ((manualArithmetic ctx).scale value scalar)=
      (scalar:K)*evaluatePair p hom x y value := by
  change evaluatePair p hom x y (SchoofPairProductWork.manual p ctx.initial ctx.cubic value
    (SchoofPairScaleWork.constant p (scalar:Int)))=_
  rw [manual_at p hom x y ctx.initial ctx.cubic ctx.initialValid root curve,constant_at]
  simp only [Int.cast_natCast]
  exact mul_comm _ _

theorem laws (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x ctx.cubic) :
    SchoofIntegerProjective.Laws (manualArithmetic ctx) (evaluatePair p hom x y) where
  zero := SchoofUnitCacheMeaning.zero_at p hom x y
  one := one_at p hom x y
  add := manual_add_at ctx hom x y root
  neg := manual_neg_at ctx hom x y
  mul := manual_at p hom x y ctx.initial ctx.cubic ctx.initialValid root curve
  scale := manual_scale_at ctx hom x y root curve
  isZero := uncached_sound ctx hom x y root curve

theorem laws_either_sign (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x ctx.cubic) :
    SchoofIntegerProjective.Laws (manualArithmetic ctx) (evaluatePair p hom x y) ∧
      SchoofIntegerProjective.Laws (manualArithmetic ctx) (evaluatePair p hom x (-y)) :=
  ⟨laws ctx hom x y root curve,laws ctx hom x (-y) root (by simpa only [neg_mul_neg] using curve)⟩

theorem coefficient_at (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0) (input : List Int) :
    evaluatePair p hom x y (SchoofCubicCacheWork.manual p ctx.initial input,[])=polyAt p hom x input := by
  change polyAt p hom x (SchoofCubicCacheWork.manual p ctx.initial input)+polyAt p hom x []*y=_
  rw [cubic_at p hom x ctx.initial input ctx.initialValid root]
  have zero : polyAt p hom x []=0 := by
    simp [polyAt,SchoofFixedCanonicalArrays.denote,castCoefficients,fromCoefficients_empty]
  rw [zero,zero_mul,add_zero]

end Cryptopals.SchoofPointFieldLaws
