import SEAElkiesSignedMatchesWork
import SchoofPointEqualityWork

set_option autoImplicit false

/-! The source always constructs the opposite point after the positive
comparison and its reached append. Negation has its full arithmetic fee;
X and Z are the same values, and the complete runtime is preserved. -/
namespace Cryptopals.SEAElkiesSignedOppositeWork

open SchoofPointRuntime SchoofPointScheduleBounds SchoofPointBranchRules SchoofReachedWork

abbrev Point := SchoofProjective.Point SchoofPairProductWork.Value

def reference (p : Nat) (point : Point) : Point :=
  ⟨point.x,(SchoofIntBridge.sourceIntegerNeg p point.y.1,SchoofIntBridge.sourceIntegerNeg p point.y.2),point.z⟩

def execute {p height width : Nat} (ctx : Context p height width) (point : Point) :
    Run Runtime SchoofPairProductWork.Value Point :=
  bind (SchoofPointArithmetic.neg ctx point.y) (fun value => returnRun (⟨point.x,value,point.z⟩ : Point) 6)

def budget (height width : Nat) : Nat := SchoofPairLinearWork.negBudget height width+7

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem checked (ctx : Context p height width) (point : Point) (good : GoodPoint p height width point) :
    Checked ctx 0 (budget height width) (execute ctx point) (.ok (reference p point))
      (GoodPoint p height width) := by
  have joined := checked_bind ctx 0 (SchoofPairLinearWork.negBudget height width) 0 6
    (SchoofPointArithmetic.neg ctx point.y) (fun value => returnRun (⟨point.x,value,point.z⟩ : Point) 6)
    (.ok (SchoofIntBridge.sourceIntegerNeg p point.y.1,SchoofIntBridge.sourceIntegerNeg p point.y.2))
    (fun value => .ok (⟨point.x,value,point.z⟩ : Point)) (SchoofUnitCacheLookupWork.GoodValue p height width)
    (GoodPoint p height width) (SchoofPointArithmetic.neg_checked ctx point.y good.2.1)
    (fun value hv => return_checked ctx (⟨point.x,value,point.z⟩ : Point) 6
      (GoodPoint p height width) ⟨good.1,hv,good.2.2⟩)
  simpa [execute,reference,budget,Except.bind,Nat.add_assoc] using joined

omit [Fact (Nat.Prime p)] in
theorem state_unchanged (ctx : Context p height width) (point : Point) (state : Runtime) :
    (execute ctx point state).state=state := rfl

theorem returned (ctx : Context p height width) (point : Point) (good : GoodPoint p height width point)
    (state : Runtime) (valid : Valid ctx state) : (execute ctx point state).result=.ok (reference p point) :=
  (checked ctx point good state valid).1

theorem reference_at {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K) (point : Point) :
    SchoofIntegerProjective.mapPoint (SchoofPairPowerMeaning.evaluatePair p hom x y) (reference p point)=
      ⟨SchoofPairPowerMeaning.evaluatePair p hom x y point.x,
        -SchoofPairPowerMeaning.evaluatePair p hom x y point.y,
        SchoofPairPowerMeaning.evaluatePair p hom x y point.z⟩ := by
  apply SchoofProjective.Point.ext
  · rfl
  · change SchoofPairPowerMeaning.polyAt p hom x (SchoofIntBridge.sourceIntegerNeg p point.y.1)+
      SchoofPairPowerMeaning.polyAt p hom x (SchoofIntBridge.sourceIntegerNeg p point.y.2)*y=_
    simp only [SchoofPairPrimitiveMeaning.negative_at,SchoofPairPowerMeaning.evaluatePair]
    ring
  · rfl

end Cryptopals.SEAElkiesSignedOppositeWork
