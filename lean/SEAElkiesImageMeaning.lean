import SEAElkiesPythonImageWork
import SEAElkiesCSharpImageWork
import SchoofFrobeniusWorkMeaning

set_option autoImplicit false

/-! The two actual one-image programs agree over every field extension
and every quotient root, including either ordinate sign before a linear
root is selected. No precomputed Frobenius image is a premise. -/
namespace Cryptopals.SEAElkiesImageMeaning

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofCubicCacheWork SchoofPreparationPrimitivesWork SchoofPairProductWork
open SchoofFrobeniusWorkMeaning

variable {K : Type*} [Field K]

theorem reduced_x_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K)
    (initial : List Int) (initialValid : Canonical p initial)
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0) :
    SchoofPairPowerMeaning.polyAt p hom x (SchoofCubicCacheWork.manual p initial [0,1])=x := by
  rw [SchoofPairPowerMeaning.cubic_at p hom x initial [0,1] initialValid modulusRoot]
  simp [SchoofPairPowerMeaning.polyAt,denote,castCoefficients,
    SchoofTorsionRing.fromCoefficients_cons,SchoofTorsionRing.fromCoefficients_empty]

theorem python_at (p field : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* K) (x y : K) (initial cubic storedX storedF : List Int)
    (initialValid : Canonical p initial)
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (xMeaning : SchoofPairPowerMeaning.polyAt p hom x storedX=x)
    (fMeaning : SchoofPairPowerMeaning.polyAt p hom x storedF=SchoofPairPowerMeaning.polyAt p hom x cubic)
    (root : Option (List Int))
    (rootReady : ∀ values, root=some values →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (odd : field%2=1) (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic)
    (state : State) (correct : Correct p initial cubic state) :
    evaluatePoint p hom x y
      (SEAElkiesPythonImageWork.execute p field initial storedX storedF root state).value=
        ⟨x^field,y^field,1⟩ := by
  let t := SEAElkiesPythonImageWork.trace p field initial storedX storedF root state
  have hx := power_correct false p initial cubic storedX field state correct
  have hh := power_correct false p initial cubic storedF ((field-1)/2) t.xP.state hx
  have vx := power_manual false p initial cubic storedX initialValid field state correct
  have vf := power_manual false p initial cubic storedF initialValid ((field-1)/2) t.xP.state hx
  have vy := SchoofProjectionWork.execute_manual false p initial cubic initialValid root
    (fun values found _ => rootReady values found) ([],t.half.value) t.half.state hh
  have xpAt : SchoofPairPowerMeaning.polyAt p hom x t.xP.value=x^field := by
    change SchoofPairPowerMeaning.polyAt p hom x
      (power false p initial storedX field state).value=_
    rw [vx,power_at p hom x initial initialValid modulusRoot,xMeaning]
  have halfAt : SchoofPairPowerMeaning.polyAt p hom x t.half.value=
      (SchoofPairPowerMeaning.polyAt p hom x cubic)^((field-1)/2) := by
    change SchoofPairPowerMeaning.polyAt p hom x
      (power false p initial storedF ((field-1)/2) t.xP.state).value=_
    rw [vf,power_at p hom x initial initialValid modulusRoot,fMeaning]
  have ypAt : SchoofPairPowerMeaning.evaluatePair p hom x y t.yP.value=y^field := by
    change SchoofPairPowerMeaning.evaluatePair p hom x y
      (SchoofProjectionWork.execute false p initial root ([],t.half.value) t.half.state).value=_
    rw [vy,SchoofProjectionWork.manual_at p hom x y initial initialValid modulusRoot root rootMeaning,
      times_y_at,halfAt,
      SchoofFrobeniusHalfPower.frobenius_y_from_square y (SchoofPairPowerMeaning.polyAt p hom x cubic) field odd curve]
    exact mul_comm _ _
  change evaluatePoint p hom x y
    ⟨(t.xP.value,[]),t.yP.value,SchoofPairPowerWork.one⟩=_
  apply SchoofProjective.Point.ext <;>
    simp only [evaluatePoint,constant_at,xpAt,ypAt,SchoofPairPowerMeaning.one_at]

theorem csharp_at (p field : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* K) (x y : K) (initial cubic : List Int)
    (initialValid : Canonical p initial)
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (root : Option (List Int))
    (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic)
    (state : State) (correct : Correct p initial cubic state) :
    evaluatePoint p hom x y
      (SEAElkiesCSharpImageWork.execute p field initial cubic root state).value=
        ⟨x^field,y^field,1⟩ := by
  let t := SEAElkiesCSharpImageWork.trace p field initial cubic root state
  have hx := SchoofFrobeniusWork.x_read_correct true p initial cubic [] state correct
  have hxp := SchoofPairPowerWork.state_correct true p initial cubic initialValid field
    (t.x.value,[]) t.x.state hx
  have hy := SEAElkiesOrdinateRead.execute_correct true p initial cubic root t.xP.state hxp
  have vx := SchoofFrobeniusWork.x_read_manual true p initial cubic [] initialValid
    (by intro impossible; cases impossible) state correct
  have xAt : SchoofPairPowerMeaning.evaluatePair p hom x y (t.x.value,[])=x := by
    rw [constant_at]
    change SchoofPairPowerMeaning.polyAt p hom x
      (SchoofFrobeniusWork.xRead true p initial [] state).value=_
    rw [vx,reduced_x_at p hom x initial initialValid modulusRoot]
  have xpAt : SchoofPairPowerMeaning.evaluatePair p hom x y t.xP.value=x^field := by
    change SchoofPairPowerMeaning.evaluatePair p hom x y
      (SchoofPairPowerWork.power true p initial cubic field (t.x.value,[]) t.x.state).value=_
    rw [SchoofPairPowerMeaning.power_at true p hom x y initial cubic initialValid
      modulusRoot curve field (t.x.value,[]) t.x.state hx,xAt]
  have yAt : SchoofPairPowerMeaning.evaluatePair p hom x y t.y.value=y :=
    SEAElkiesOrdinateRead.execute_at true p hom x y initial cubic initialValid modulusRoot root
      (by intro values _ impossible; cases impossible) rootMeaning t.xP.state hxp
  have ypAt : SchoofPairPowerMeaning.evaluatePair p hom x y t.yP.value=y^field := by
    change SchoofPairPowerMeaning.evaluatePair p hom x y
      (SchoofPairPowerWork.power true p initial cubic field t.y.value t.y.state).value=_
    rw [SchoofPairPowerMeaning.power_at true p hom x y initial cubic initialValid
      modulusRoot curve field t.y.value t.y.state hy,yAt]
  change evaluatePoint p hom x y ⟨t.xP.value,t.yP.value,SchoofPairPowerWork.one⟩=_
  apply SchoofProjective.Point.ext <;>
    simp only [evaluatePoint,xpAt,ypAt,SchoofPairPowerMeaning.one_at]

theorem csharp_both_signs (p field : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* K) (x y : K) (initial cubic : List Int)
    (initialValid : Canonical p initial)
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic)
    (state : State) (correct : Correct p initial cubic state) :
    evaluatePoint p hom x y
      (SEAElkiesCSharpImageWork.execute p field initial cubic none state).value=⟨x^field,y^field,1⟩ ∧
    evaluatePoint p hom x (-y)
      (SEAElkiesCSharpImageWork.execute p field initial cubic none state).value=⟨x^field,(-y)^field,1⟩ := by
  constructor
  · exact csharp_at p field hom x y initial cubic initialValid modulusRoot none
      (by intro values impossible; cases impossible) curve state correct
  · exact csharp_at p field hom x (-y) initial cubic initialValid modulusRoot none
      (by intro values impossible; cases impossible) (by simpa only [neg_mul_neg] using curve) state correct

end Cryptopals.SEAElkiesImageMeaning
