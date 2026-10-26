import SchoofFrobeniusWork

set_option autoImplicit false

/-! Exact array erasure and actual Frobenius-image semantics. Manual
reduction is derived at every quotient root; no supplied reduction oracle
or successful image is a theorem premise. -/
namespace Cryptopals.SchoofFrobeniusWorkMeaning

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofCubicCacheWork SchoofPreparationPrimitivesWork SchoofPairProductWork SchoofFrobeniusWork

def manual (p field : Nat) (initial cubic : List Int) (root : Option (List Int)) : Images :=
  let x := SchoofCubicCacheWork.manual p initial [0,1]
  let xP := manualPower p initial x field
  let xPP := manualPower p initial xP field
  let f := SchoofCubicCacheWork.manual p initial cubic
  let half := manualPower p initial f ((field-1)/2)
  let halfP := manualPower p initial half field
  let second := SchoofModularProductWork.manual p initial half halfP
  (⟨(xP,[]),SchoofProjectionWork.manual p initial root ([],half),SchoofPairPowerWork.one⟩,
    ⟨(xPP,[]),SchoofProjectionWork.manual p initial root ([],second),SchoofPairPowerWork.one⟩)

theorem execute_manual (csharp : Bool) (p field : Nat) [Fact (Nat.Prime p)] (initial cubic storedX : List Int)
    (initialValid : Canonical p initial) (storedCorrect : csharp=false → storedX=SchoofCubicCacheWork.manual p initial [0,1])
    (root : Option (List Int)) (rootReady : ∀ values, root=some values → csharp=false →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (state : State) (correct : Correct p initial cubic state) :
    (execute csharp p field initial cubic storedX root state).value=manual p field initial cubic root := by
  let t := trace csharp p field initial cubic storedX root state
  have hx := x_read_correct csharp p initial cubic storedX state correct
  have hxp := power_correct csharp p initial cubic t.x.value field t.x.state hx
  have hxpp := power_correct csharp p initial cubic t.xP.value field t.xP.state hxp
  have hf := load_correct csharp p initial cubic initialValid t.xPP.state hxpp
  have hh := power_correct csharp p initial cubic t.cubic.value ((field-1)/2) t.cubic.state hf
  have hhp := power_correct csharp p initial cubic t.half.value field t.half.state hh
  have hs := multiply_correct csharp p initial cubic t.half.value t.halfP.value t.halfP.state hhp
  have hyp := SchoofProjectionWork.execute_correct csharp p initial cubic root ([],t.half.value) t.second.state hs
  have vx := x_read_manual csharp p initial cubic storedX initialValid storedCorrect state correct
  have vxp := power_manual csharp p initial cubic t.x.value initialValid field t.x.state hx
  have vxpp := power_manual csharp p initial cubic t.xP.value initialValid field t.xP.state hxp
  have vf := load_manual csharp p initial cubic initialValid t.xPP.state hxpp
  have vh := power_manual csharp p initial cubic t.cubic.value initialValid ((field-1)/2) t.cubic.state hf
  have vhp := power_manual csharp p initial cubic t.half.value initialValid field t.half.state hh
  have vs := multiply_manual csharp p initial cubic t.half.value t.halfP.value initialValid t.halfP.state hhp
  have vyp := SchoofProjectionWork.execute_manual csharp p initial cubic initialValid root rootReady ([],t.half.value) t.second.state hs
  have vypp := SchoofProjectionWork.execute_manual csharp p initial cubic initialValid root rootReady ([],t.second.value) t.yP.state hyp
  change t.x.value=SchoofCubicCacheWork.manual p initial [0,1] at vx
  change t.xP.value=manualPower p initial t.x.value field at vxp
  change t.xPP.value=manualPower p initial t.xP.value field at vxpp
  change t.cubic.value=SchoofCubicCacheWork.manual p initial cubic at vf
  change t.half.value=manualPower p initial t.cubic.value ((field-1)/2) at vh
  change t.halfP.value=manualPower p initial t.half.value field at vhp
  change t.second.value=SchoofModularProductWork.manual p initial t.half.value t.halfP.value at vs
  change t.yP.value=SchoofProjectionWork.manual p initial root ([],t.half.value) at vyp
  change t.yPP.value=SchoofProjectionWork.manual p initial root ([],t.second.value) at vypp
  change ((⟨(t.xP.value,[]),t.yP.value,SchoofPairPowerWork.one⟩,
    ⟨(t.xPP.value,[]),t.yPP.value,SchoofPairPowerWork.one⟩) : Images)=_
  rw [vxpp,vxp,vypp,vyp,vs,vhp,vh,vf,vx]
  rfl

theorem policies_agree (p field : Nat) [Fact (Nat.Prime p)] (initial cubic storedX : List Int)
    (initialValid : Canonical p initial) (storedCorrect : storedX=SchoofCubicCacheWork.manual p initial [0,1])
    (root : Option (List Int)) (rootReady : ∀ values, root=some values →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (python csharp : State) (pythonCorrect : Correct p initial cubic python) (csharpCorrect : Correct p initial cubic csharp) :
    (execute false p field initial cubic storedX root python).value=
      (execute true p field initial cubic storedX root csharp).value := by
  rw [execute_manual false p field initial cubic storedX initialValid (fun _ => storedCorrect) root
      (fun values found _ => rootReady values found) python pythonCorrect,
    execute_manual true p field initial cubic storedX initialValid (by intro impossible; cases impossible) root
      (by intro values _ impossible; cases impossible) csharp csharpCorrect]

variable {K : Type*} [Field K]

theorem power_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K) (initial : List Int)
    (initialValid : Canonical p initial) (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (input : List Int) (exponent : Nat) :
    SchoofPairPowerMeaning.polyAt p hom x (manualPower p initial input exponent)=
      (SchoofPairPowerMeaning.polyAt p hom x input)^exponent := by
  unfold manualPower
  rw [SchoofSourceBinaryPower.loop_meaning (SchoofModularProductWork.manual p initial) (SchoofPairPowerMeaning.polyAt p hom x)
    (SchoofPairPowerMeaning.product_at p hom x initial initialValid modulusRoot)]
  have one : SchoofPairPowerMeaning.polyAt p hom x [1]=1 := by
    simp [SchoofPairPowerMeaning.polyAt,denote,castCoefficients,SchoofTorsionRing.fromCoefficients_cons,SchoofTorsionRing.fromCoefficients_empty]
  rw [one,_root_.one_mul]

noncomputable def evaluatePoint (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (point : SchoofProjective.Point Value) : SchoofProjective.Point K :=
  ⟨SchoofPairPowerMeaning.evaluatePair p hom x y point.x,SchoofPairPowerMeaning.evaluatePair p hom x y point.y,
    SchoofPairPowerMeaning.evaluatePair p hom x y point.z⟩

theorem constant_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K) (value : List Int) :
    SchoofPairPowerMeaning.evaluatePair p hom x y (value,[])=SchoofPairPowerMeaning.polyAt p hom x value := by
  have empty : SchoofPairPowerMeaning.polyAt p hom x []=0 := by
    simp [SchoofPairPowerMeaning.polyAt,denote,castCoefficients,SchoofTorsionRing.fromCoefficients_empty]
  simp only [SchoofPairPowerMeaning.evaluatePair,empty,zero_mul,add_zero]

theorem times_y_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K) (value : List Int) :
    SchoofPairPowerMeaning.evaluatePair p hom x y ([],value)=SchoofPairPowerMeaning.polyAt p hom x value*y := by
  have empty : SchoofPairPowerMeaning.polyAt p hom x []=0 := by
    simp [SchoofPairPowerMeaning.polyAt,denote,castCoefficients,SchoofTorsionRing.fromCoefficients_empty]
  simp only [SchoofPairPowerMeaning.evaluatePair,empty,zero_add]

theorem manual_meaning (p field : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (initial cubic : List Int) (initialValid : Canonical p initial) (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (root : Option (List Int)) (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (odd : field%2=1) (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic) :
    evaluatePoint p hom x y (manual p field initial cubic root).1=⟨x^field,y^field,1⟩ ∧
      evaluatePoint p hom x y (manual p field initial cubic root).2=⟨(x^field)^field,(y^field)^field,1⟩ := by
  let xPoly := SchoofCubicCacheWork.manual p initial [0,1]
  let xp := manualPower p initial xPoly field
  let xpp := manualPower p initial xp field
  let f := SchoofCubicCacheWork.manual p initial cubic
  let half := manualPower p initial f ((field-1)/2)
  let halfP := manualPower p initial half field
  let second := SchoofModularProductWork.manual p initial half halfP
  have xAt : SchoofPairPowerMeaning.polyAt p hom x xPoly=x := by
    rw [SchoofPairPowerMeaning.cubic_at p hom x initial [0,1] initialValid modulusRoot]
    simp [SchoofPairPowerMeaning.polyAt,denote,castCoefficients,SchoofTorsionRing.fromCoefficients_cons,SchoofTorsionRing.fromCoefficients_empty]
  have xpAt : SchoofPairPowerMeaning.polyAt p hom x xp=x^field := by
    rw [power_at p hom x initial initialValid modulusRoot,xAt]
  have xppAt : SchoofPairPowerMeaning.polyAt p hom x xpp=(x^field)^field := by
    rw [power_at p hom x initial initialValid modulusRoot,xpAt]
  have fAt : SchoofPairPowerMeaning.polyAt p hom x f=SchoofPairPowerMeaning.polyAt p hom x cubic :=
    SchoofPairPowerMeaning.cubic_at p hom x initial cubic initialValid modulusRoot
  have halfAt : SchoofPairPowerMeaning.polyAt p hom x half=(SchoofPairPowerMeaning.polyAt p hom x cubic)^((field-1)/2) := by
    rw [power_at p hom x initial initialValid modulusRoot,fAt]
  have halfPAt : SchoofPairPowerMeaning.polyAt p hom x halfP=(SchoofPairPowerMeaning.polyAt p hom x half)^field :=
    power_at p hom x initial initialValid modulusRoot half field
  have secondAt : SchoofPairPowerMeaning.polyAt p hom x second=
      (SchoofPairPowerMeaning.polyAt p hom x cubic)^((field-1)/2)*
        ((SchoofPairPowerMeaning.polyAt p hom x cubic)^((field-1)/2))^field := by
    rw [SchoofPairPowerMeaning.product_at p hom x initial initialValid modulusRoot,halfPAt,halfAt]
  have ypAt : SchoofPairPowerMeaning.evaluatePair p hom x y (SchoofProjectionWork.manual p initial root ([],half))=y^field := by
    rw [SchoofProjectionWork.manual_at p hom x y initial initialValid modulusRoot root rootMeaning,
      times_y_at,halfAt,SchoofFrobeniusHalfPower.frobenius_y_from_square y (SchoofPairPowerMeaning.polyAt p hom x cubic) field odd curve]
    exact mul_comm _ _
  have yppAt : SchoofPairPowerMeaning.evaluatePair p hom x y (SchoofProjectionWork.manual p initial root ([],second))=(y^field)^field := by
    rw [SchoofProjectionWork.manual_at p hom x y initial initialValid modulusRoot root rootMeaning,times_y_at,secondAt]
    conv_rhs => rw [← pow_mul,SchoofFrobeniusHalfPower.frobenius_square_reuses_half_factor y (SchoofPairPowerMeaning.polyAt p hom x cubic) field odd curve]
    exact mul_comm _ _
  change evaluatePoint p hom x y ⟨(xp,[]),SchoofProjectionWork.manual p initial root ([],half),SchoofPairPowerWork.one⟩=_ ∧
    evaluatePoint p hom x y ⟨(xpp,[]),SchoofProjectionWork.manual p initial root ([],second),SchoofPairPowerWork.one⟩=_
  constructor
  · apply SchoofProjective.Point.ext <;> simp only [evaluatePoint,constant_at,xpAt,ypAt,SchoofPairPowerMeaning.one_at]
  · apply SchoofProjective.Point.ext <;> simp only [evaluatePoint,constant_at,xppAt,yppAt,SchoofPairPowerMeaning.one_at]

theorem execute_meaning (csharp : Bool) (p field : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x y : K)
    (initial cubic storedX : List Int) (initialValid : Canonical p initial)
    (storedCorrect : csharp=false → storedX=SchoofCubicCacheWork.manual p initial [0,1])
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (root : Option (List Int)) (rootReady : ∀ values, root=some values → csharp=false →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (odd : field%2=1) (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic)
    (state : State) (correct : Correct p initial cubic state) :
    evaluatePoint p hom x y (execute csharp p field initial cubic storedX root state).value.1=⟨x^field,y^field,1⟩ ∧
      evaluatePoint p hom x y (execute csharp p field initial cubic storedX root state).value.2=⟨(x^field)^field,(y^field)^field,1⟩ := by
  rw [execute_manual csharp p field initial cubic storedX initialValid storedCorrect root rootReady state correct]
  exact manual_meaning p field hom x y initial cubic initialValid modulusRoot root rootMeaning odd curve

end Cryptopals.SchoofFrobeniusWorkMeaning
