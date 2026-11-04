import SEAElkiesKernelPointMeaning

set_option autoImplicit false

/-! The actual arithmetic evaluator and subsequent literal empty-pair
test in the existing projective runtime. Neither uses a unit query or
changes the successful-unit cache. False closure keeps reached work. -/
namespace Cryptopals.SEAElkiesKernelRuntime

open SchoofIntBridge SchoofFixedCanonicalArrays SchoofCubicCacheWork
open SchoofPointRuntime SchoofReachedWork SchoofUnitCacheLookupWork

abbrev Point := SEAElkiesKernelPointWork.Point

def run {p height width : Nat} (ctx : Context p height width) (low : List Int)
    (leading : Int) (point : Point) : Run Runtime Value Value :=
  liftArithmetic (SEAElkiesKernelPointWork.execute ctx low leading point)

def closure {p height width : Nat} (ctx : Context p height width) (low : List Int)
    (leading : Int) (point : Point) : Run Runtime Value Bool :=
  bind (run ctx low leading point) SchoofPointArithmetic.literalZero

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem good_point_of_frame (point : Point)
    (canonical : SEAElkiesSeedImageWork.PointCanonical p point)
    (bounded : SEAElkiesSeedImageWork.PointBounded height width point) :
    SchoofPointScheduleBounds.GoodPoint p height width point :=
  ⟨⟨canonical.1,bounded.1⟩,⟨canonical.2.1,bounded.2.1⟩,⟨canonical.2.2,bounded.2.2⟩⟩

theorem checked (ctx : Context p height width) (low : List Int) (leading : Int)
    (point : Point) (good : SchoofPointScheduleBounds.GoodPoint p height width point) :
    Checked ctx 0 (SEAElkiesKernelPointWork.budget ctx low leading) (run ctx low leading point)
      (.ok (SEAElkiesKernelPointWork.manual ctx low leading point)) (GoodValue p height width) := by
  apply lift_checked
  intro state valid correct
  have closed := SEAElkiesKernelPointWork.execute_closed ctx low leading point good state valid
  exact ⟨closed.1,closed.2.1,SEAElkiesKernelPointWork.state_correct ctx low leading point state correct,
    SEAElkiesKernelPointWork.erases ctx low leading point state correct,closed.2.2⟩

omit [Fact (Nat.Prime p)] in
theorem units_unchanged (ctx : Context p height width) (low : List Int) (leading : Int)
    (point : Point) (state : Runtime) : (run ctx low leading point state).state.units=state.units := rfl

theorem closure_checked (ctx : Context p height width) (low : List Int) (leading : Int)
    (point : Point) (good : SchoofPointScheduleBounds.GoodPoint p height width point) :
    Checked ctx 0 (SEAElkiesKernelPointWork.budget ctx low leading+equalityBudget height width+3)
      (closure ctx low leading point)
      (.ok (decide (SEAElkiesKernelPointWork.manual ctx low leading point=([],[])))) (fun _ => True) := by
  have combined := checked_bind ctx 0 (SEAElkiesKernelPointWork.budget ctx low leading) 0 (equalityBudget height width+2)
    (run ctx low leading point) SchoofPointArithmetic.literalZero
    (.ok (SEAElkiesKernelPointWork.manual ctx low leading point))
    (fun value => .ok (decide (value=([],[])))) (GoodValue p height width) (fun _ => True)
    (checked ctx low leading point good)
    (fun value hv => SchoofPointArithmetic.literal_zero_checked ctx value hv)
  simpa [closure,Nat.add_assoc,Except.bind] using combined

theorem accepted_iff (ctx : Context p height width) (low : List Int) (leading : Int)
    (point : Point) (good : SchoofPointScheduleBounds.GoodPoint p height width point)
    (state : Runtime) (valid : Valid ctx state) :
    (closure ctx low leading point state).result=.ok true ↔
      SEAElkiesKernelPointWork.manual ctx low leading point=([],[]) := by
  have result := (closure_checked ctx low leading point good state valid).1
  rw [result]
  simp

theorem accepted_root {K : Type*} [Field K] (ctx : Context p height width)
    (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x ctx.cubic)
    (low : List Int) (leading : Int) (point : Point)
    (good : SchoofPointScheduleBounds.GoodPoint p height width point) (u : K)
    (coordinate : SchoofPairPowerMeaning.evaluatePair p hom x y point.x=
      u*(SchoofPairPowerMeaning.evaluatePair p hom x y point.z)^2)
    (nonzero : SchoofPairPowerMeaning.evaluatePair p hom x y point.z≠0)
    (state : Runtime) (valid : Valid ctx state)
    (accepted : (closure ctx low leading point state).result=.ok true) :
    (denote p (low++[leading])).eval₂ hom u=0 := by
  have zero := (accepted_iff ctx low leading point good state valid).mp accepted
  have literal := (SEAElkiesKernelPointWork.erases ctx low leading point state.arithmetic valid.2.1).trans zero
  exact SEAElkiesKernelPointMeaning.literal_zero_implies_root ctx hom x y root curve low leading point u
    coordinate nonzero state.arithmetic valid.2.1 literal

end Cryptopals.SEAElkiesKernelRuntime
