import SchoofPairPowerWork
import SchoofFrobeniusPreparation

set_option autoImplicit false

/-! Semantic refinement of the actual five-product pair arithmetic at
every root of the quotient modulus and either valid cubic-root sign.
No executable field or polynomial library is used by the source route. -/
namespace Cryptopals.SchoofPairPowerMeaning

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofTorsionRing
open SchoofCubicCacheWork SchoofPairProductWork

variable {K : Type*} [Field K]

noncomputable def polyAt (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K) (values : List Int) : K :=
  (denote p values).eval₂ hom x

noncomputable def evaluatePair (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K) (value : Value) : K :=
  polyAt p hom x value.1+polyAt p hom x value.2*y

theorem remainder_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K) (initial : List Int)
    (root : (denote p (initial++[1])).eval₂ hom x=0) (value : (ZMod p)[X]) :
    (value %ₘ denote p (initial++[1])).eval₂ hom x=value.eval₂ hom x := by
  rw [modByMonic_eq_sub_mul_div,eval₂_sub,eval₂_mul,root,zero_mul,sub_zero]

theorem product_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K) (initial : List Int)
    (initialValid : Canonical p initial) (root : (denote p (initial++[1])).eval₂ hom x=0) (left right : List Int) :
    polyAt p hom x (SchoofModularProductWork.manual p initial left right)=polyAt p hom x left*polyAt p hom x right := by
  have actual := SchoofReductionDispatchWork.schoolbook_correct true p initial (multiplyIntegerLoops p left right) initialValid
  have multiplied : denote p (multiplyIntegerLoops p left right)=denote p left*denote p right := multiplyIntegerLoops_correct p left right
  rw [multiplied] at actual
  unfold polyAt
  change (denote p (SchoofModularProductWork.manual p initial left right)).eval₂ hom x=_
  rw [show denote p (SchoofModularProductWork.manual p initial left right)=
    (denote p left*denote p right)%ₘdenote p (initial++[1]) from actual,
    remainder_at p hom x initial root,eval₂_mul]

theorem sum_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K) (initial : List Int)
    (initialValid : Canonical p initial) (root : (denote p (initial++[1])).eval₂ hom x=0) (left right : List Int) :
    polyAt p hom x (SchoofModularSumWork.manual p initial left right)=polyAt p hom x left+polyAt p hom x right := by
  have actual := SchoofReductionDispatchWork.schoolbook_correct true p initial (addCoefficientLists left right) initialValid
  rw [SchoofModularSumWork.raw_polynomial] at actual
  unfold polyAt
  change (denote p (SchoofModularSumWork.manual p initial left right)).eval₂ hom x=_
  rw [show denote p (SchoofModularSumWork.manual p initial left right)=
    (denote p left+denote p right)%ₘdenote p (initial++[1]) from actual,
    remainder_at p hom x initial root,eval₂_add]

theorem cubic_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K) (initial cubic : List Int)
    (initialValid : Canonical p initial) (root : (denote p (initial++[1])).eval₂ hom x=0) :
    polyAt p hom x (SchoofCubicCacheWork.manual p initial cubic)=polyAt p hom x cubic := by
  unfold polyAt SchoofCubicCacheWork.manual
  rw [SchoofReductionDispatchWork.schoolbook_correct true p initial cubic initialValid,remainder_at p hom x initial root]

theorem manual_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K) (initial cubic : List Int)
    (initialValid : Canonical p initial) (root : (denote p (initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x cubic) (left right : Value) :
    evaluatePair p hom x y (manual p initial cubic left right)=evaluatePair p hom x y left*evaluatePair p hom x y right := by
  unfold evaluatePair SchoofPairProductWork.manual
  simp only [sum_at p hom x initial initialValid root,product_at p hom x initial initialValid root,
    cubic_at p hom x initial cubic initialValid root]
  rw [← curve]
  ring

theorem step_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K) (initial cubic : List Int)
    (initialValid : Canonical p initial) (root : (denote p (initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x cubic) (left right : Value) (state : State) (correct : Correct p initial cubic state) :
    evaluatePair p hom x y (step csharp p initial cubic left right state).value=evaluatePair p hom x y left*evaluatePair p hom x y right := by
  rw [value_manual csharp p initial cubic initialValid left right state correct]
  exact manual_at p hom x y initial cubic initialValid root curve left right

theorem one_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K) :
    evaluatePair p hom x y SchoofPairPowerWork.one=1 := by
  simp [evaluatePair,polyAt,SchoofPairPowerWork.one,denote,castCoefficients,fromCoefficients_cons,fromCoefficients_empty]

theorem power_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K) (initial cubic : List Int)
    (initialValid : Canonical p initial) (root : (denote p (initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x cubic) (exponent : Nat) (value : Value) (state : State) (correct : Correct p initial cubic state) :
    evaluatePair p hom x y (SchoofPairPowerWork.power csharp p initial cubic exponent value state).value=(evaluatePair p hom x y value)^exponent := by
  rw [SchoofPairPowerWork.erases csharp p initial cubic initialValid exponent value state correct,
    SchoofSourceBinaryPower.loop_meaning (manual p initial cubic) (evaluatePair p hom x y)
      (manual_at p hom x y initial cubic initialValid root curve),one_at,_root_.one_mul]

theorem either_sign (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K) (initial cubic : List Int)
    (initialValid : Canonical p initial) (root : (denote p (initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x cubic) (exponent : Nat) (value : Value) (state : State) (correct : Correct p initial cubic state) :
    evaluatePair p hom x (-y) (SchoofPairPowerWork.power csharp p initial cubic exponent value state).value=(evaluatePair p hom x (-y) value)^exponent :=
  power_at csharp p hom x (-y) initial cubic initialValid root (by simpa only [neg_mul_neg] using curve) exponent value state correct

end Cryptopals.SchoofPairPowerMeaning
