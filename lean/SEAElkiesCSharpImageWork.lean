import SEAElkiesOrdinateRead
import SchoofFrobeniusWork

set_option autoImplicit false

/-! C# prepares one image with two full quotient-pair powers. X and Y
are read for those powers independently of the earlier seed-point reads.
Every power retains its unused final square and shared lazy-cubic state. -/
namespace Cryptopals.SEAElkiesCSharpImageWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SchoofPairProductWork

abbrev Point := SchoofProjective.Point Value

structure Trace where
  x : SchoofPreparationPrimitivesWork.Call
  xP : SchoofBinaryPowerWork.Report Value State
  y : SchoofBinaryPowerWork.Step Value State
  yP : SchoofBinaryPowerWork.Report Value State

def trace (p field : Nat) (initial cubic : List Int)
    (root : Option (List Int)) (state : State) : Trace :=
  let x := SchoofFrobeniusWork.xRead true p initial [] state
  let xP := SchoofPairPowerWork.power true p initial cubic field (x.value,[]) x.state
  let y := SEAElkiesOrdinateRead.execute true p initial root xP.state
  let yP := SchoofPairPowerWork.power true p initial cubic field y.value y.state
  ⟨x,xP,y,yP⟩

def execute (p field : Nat) (initial cubic : List Int)
    (root : Option (List Int)) (state : State) : SchoofBinaryPowerWork.Step Point State :=
  let t := trace p field initial cubic root state
  ⟨⟨t.xP.value,t.yP.value,SchoofPairPowerWork.one⟩,t.yP.state,
    t.x.cost+SchoofPairPowerWork.cost true p initial cubic field (t.x.value,[]) t.x.state+
    t.y.cost+SchoofPairPowerWork.cost true p initial cubic field t.y.value t.y.state+10⟩

def budget (height degree width exponentBits : Nat) : Nat :=
  reductionBudget height degree width+
    2*SchoofPairPowerWork.budget height degree width exponentBits+
      SEAElkiesOrdinateRead.budget height degree width+10

theorem execute_closed (p field height width exponentBits : Nat)
    (oneLt : 1 < p) (within : p < 2^height) (fieldBound : field.size ≤ exponentBits)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    let result := execute p field initial cubic root state
    BoundedValue height width result.value.x ∧ BoundedValue height width result.value.y ∧
      BoundedValue height width result.value.z ∧ BoundedState p height width result.state ∧
      result.cost+potential height initial.length width result.state ≤
        budget height initial.length width exponentBits+potential height initial.length width state := by
  let t := trace p field initial cubic root state
  have empty : Bounded height width [] := ⟨Nat.zero_le _,by intro cell member; cases member⟩
  have hx := SchoofFrobeniusWork.x_read_closed true p height width oneLt within
    initial [] initialValid degreeBound wide empty state valid
  have hxp := SchoofPairPowerWork.bounded_cost true p height width exponentBits oneLt within
    initial cubic initialValid degreeBound (by omega) cubicBound field fieldBound
    (t.x.value,[]) ⟨hx.1,empty⟩ t.x.state hx.2.1
  have cxp := SchoofPairPowerWork.cost_potential true p height width exponentBits oneLt within
    initial cubic initialValid degreeBound (by omega) cubicBound field fieldBound
    (t.x.value,[]) ⟨hx.1,empty⟩ t.x.state hx.2.1
  have hy := SEAElkiesOrdinateRead.execute_closed true p height width oneLt within
    initial initialValid degreeBound (by omega) root rootBound t.xP.state hxp.2.2.1
  have hyp := SchoofPairPowerWork.bounded_cost true p height width exponentBits oneLt within
    initial cubic initialValid degreeBound (by omega) cubicBound field fieldBound
    t.y.value hy.1 t.y.state hy.2.1
  have cyp := SchoofPairPowerWork.cost_potential true p height width exponentBits oneLt within
    initial cubic initialValid degreeBound (by omega) cubicBound field fieldBound
    t.y.value hy.1 t.y.state hy.2.1
  refine ⟨hxp.1,hyp.1,SchoofPairPowerWork.one_bounded p height width oneLt within (by omega),hyp.2.2.1,?_⟩
  have cx := hx.2.2
  have cy := hy.2.2
  have px : potential height initial.length width t.x.state=potential height initial.length width state := rfl
  have py : potential height initial.length width t.y.state=potential height initial.length width t.xP.state :=
    SEAElkiesOrdinateRead.execute_potential true p height initial.length width initial root t.xP.state
  change SchoofPairPowerWork.cost true p initial cubic field (t.x.value,[]) t.x.state+
    potential height initial.length width t.xP.state ≤ _ at cxp
  change SchoofPairPowerWork.cost true p initial cubic field t.y.value t.y.state+
    potential height initial.length width t.yP.state ≤ _ at cyp
  rw [px] at cxp
  rw [py] at cyp
  change t.x.cost+SchoofPairPowerWork.cost true p initial cubic field (t.x.value,[]) t.x.state+
    t.y.cost+SchoofPairPowerWork.cost true p initial cubic field t.y.value t.y.state+10+
    potential height initial.length width t.yP.state ≤ _
  unfold budget
  dsimp only [t,trace] at *
  omega

theorem state_correct (p field : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : Option (List Int)) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (execute p field initial cubic root state).state := by
  let t := trace p field initial cubic root state
  have hx := SchoofFrobeniusWork.x_read_correct true p initial cubic [] state correct
  have hxp := SchoofPairPowerWork.state_correct true p initial cubic initialValid field
    (t.x.value,[]) t.x.state hx
  have hy := SEAElkiesOrdinateRead.execute_correct true p initial cubic root t.xP.state hxp
  exact SchoofPairPowerWork.state_correct true p initial cubic initialValid field t.y.value t.y.state hy

theorem power_calls_exact (p field : Nat) (initial cubic : List Int)
    (root : Option (List Int)) (state : State) :
    let t := trace p field initial cubic root state
    t.xP.calls=field.size+SchoofBinaryPowerWork.ones field ∧
      t.yP.calls=field.size+SchoofBinaryPowerWork.ones field := by
  exact ⟨SchoofPairPowerWork.calls_exact true p initial cubic field _ _,
    SchoofPairPowerWork.calls_exact true p initial cubic field _ _⟩

theorem cubic_ready (p field : Nat) (positive : 0 < field) (initial cubic : List Int)
    (root : Option (List Int)) (state : State) :
    (execute p field initial cubic root state).state.cubic.isSome=true :=
  SchoofPairPowerWork.positive_ready true p initial cubic field positive _ _

theorem output_canonical (p field : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (root : Option (List Int)) (state : State) :
    let result := execute p field initial cubic root state
    SchoofPairPowerWork.CanonicalValue p result.value.x ∧
      SchoofPairPowerWork.CanonicalValue p result.value.y ∧
      SchoofPairPowerWork.CanonicalValue p result.value.z := by
  exact ⟨SchoofPairPowerWork.value_canonical true p initial cubic field _ _,
    SchoofPairPowerWork.value_canonical true p initial cubic field _ _,
    ⟨SchoofCachedPowerWork.one_normalized p,rfl⟩⟩

end Cryptopals.SEAElkiesCSharpImageWork
