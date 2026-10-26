import SchoofProjectionWork

set_option autoImplicit false

/-! Source-shaped Frobenius preparation: four separate polynomial powers,
one extra product and two real projections, with each native property read.
Initialization of the monic modulus and eager stored values is separate. -/
namespace Cryptopals.SchoofFrobeniusWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofCubicCacheWork SchoofPreparationPrimitivesWork SchoofPairProductWork

def xRead (csharp : Bool) (p : Nat) (initial stored : List Int) (state : State) : SchoofPreparationPrimitivesWork.Call :=
  if csharp then reduce csharp p initial [0,1] state else ⟨stored,state,2⟩

theorem x_read_closed (csharp : Bool) (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial stored : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (wide : 2 ≤ width) (storedBound : Bounded height width stored) (state : State) (valid : BoundedState p height width state) :
    Bounded height width (xRead csharp p initial stored state).value ∧
      BoundedState p height width (xRead csharp p initial stored state).state ∧
      (xRead csharp p initial stored state).cost ≤ reductionBudget height initial.length width := by
  cases csharp
  · exact ⟨storedBound,valid,by change 2 ≤ _; unfold reductionBudget; omega⟩
  · have input : Bounded height width [0,1] := by
      apply canonical_bounded p height width within
      · intro cell member
        simp only [List.mem_cons,List.not_mem_nil,or_false] at member
        rcases member with rfl|rfl <;> constructor <;> omega
      · simpa only [List.length_cons,List.length_nil] using wide
    exact reduce_closed true p height width oneLt within initial [0,1] initialValid degreeBound (by omega) input state valid

theorem x_read_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic stored : List Int)
    (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (xRead csharp p initial stored state).state := by
  cases csharp
  · exact correct
  · exact reduce_correct true p initial cubic [0,1] state correct

theorem x_read_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic stored : List Int)
    (initialValid : Canonical p initial) (storedCorrect : csharp=false → stored=SchoofCubicCacheWork.manual p initial [0,1])
    (state : State) (correct : Correct p initial cubic state) :
    (xRead csharp p initial stored state).value=SchoofCubicCacheWork.manual p initial [0,1] := by
  cases csharp
  · exact storedCorrect rfl
  · exact reduce_manual true p initial cubic [0,1] initialValid state correct

structure Trace where
  x : SchoofPreparationPrimitivesWork.Call
  xP : SchoofPreparationPrimitivesWork.Call
  xPP : SchoofPreparationPrimitivesWork.Call
  cubic : SchoofPreparationPrimitivesWork.Call
  half : SchoofPreparationPrimitivesWork.Call
  halfP : SchoofPreparationPrimitivesWork.Call
  second : SchoofPreparationPrimitivesWork.Call
  yP : SchoofBinaryPowerWork.Step Value State
  yPP : SchoofBinaryPowerWork.Step Value State

def trace (csharp : Bool) (p field : Nat) (initial cubic storedX : List Int) (root : Option (List Int)) (state : State) : Trace :=
  let x := xRead csharp p initial storedX state
  let xP := power csharp p initial x.value field x.state
  let xPP := power csharp p initial xP.value field xP.state
  let f := load csharp p initial cubic xPP.state
  let half := power csharp p initial f.value ((field-1)/2) f.state
  let halfP := power csharp p initial half.value field half.state
  let second := multiply csharp p initial half.value halfP.value halfP.state
  let yP := SchoofProjectionWork.execute csharp p initial root ([],half.value) second.state
  let yPP := SchoofProjectionWork.execute csharp p initial root ([],second.value) yP.state
  ⟨x,xP,xPP,f,half,halfP,second,yP,yPP⟩

abbrev Images := SchoofProjective.Point Value × SchoofProjective.Point Value

def scalarCost (field : Nat) : Nat :=
  SchoofSchoolbookWork.charge field 2+SchoofSchoolbookWork.charge field 1+
    SchoofSchoolbookWork.charge (field-1 : Nat) 2+9

def execute (csharp : Bool) (p field : Nat) (initial cubic storedX : List Int) (root : Option (List Int)) (state : State) :
    SchoofBinaryPowerWork.Step Images State :=
  let t := trace csharp p field initial cubic storedX root state
  ⟨(⟨(t.xP.value,[]),t.yP.value,SchoofPairPowerWork.one⟩,
      ⟨(t.xPP.value,[]),t.yPP.value,SchoofPairPowerWork.one⟩),
    t.yPP.state,t.x.cost+t.xP.cost+t.xPP.cost+t.cubic.cost+t.half.cost+t.halfP.cost+
      t.second.cost+t.yP.cost+t.yPP.cost+scalarCost field+12⟩

def Good (p height width budget : Nat) (call : SchoofPreparationPrimitivesWork.Call) : Prop :=
  Bounded height width call.value ∧ BoundedState p height width call.state ∧ call.cost ≤ budget

def GoodPair (p height width budget : Nat) (call : SchoofBinaryPowerWork.Step Value State) : Prop :=
  BoundedValue height width call.value ∧ BoundedState p height width call.state ∧ call.cost ≤ budget

theorem trace_closed (csharp : Bool) (p field height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (fieldBound : field.size ≤ exponentBits) (initial cubic storedX : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (storedBound : Bounded height width storedX)
    (root : Option (List Int)) (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    let t := trace csharp p field initial cubic storedX root state
    Good p height width (reductionBudget height initial.length width) t.x ∧
    Good p height width (SchoofCachedPowerWork.budget height initial.length width exponentBits) t.xP ∧
    Good p height width (SchoofCachedPowerWork.budget height initial.length width exponentBits) t.xPP ∧
    Good p height width (missBudget height initial.length width+2) t.cubic ∧
    Good p height width (SchoofCachedPowerWork.budget height initial.length width exponentBits) t.half ∧
    Good p height width (SchoofCachedPowerWork.budget height initial.length width exponentBits) t.halfP ∧
    Good p height width (SchoofModularProductWork.budget height initial.length width) t.second ∧
    GoodPair p height width (SchoofProjectionWork.budget height initial.length width) t.yP ∧
    GoodPair p height width (SchoofProjectionWork.budget height initial.length width) t.yPP := by
  let t := trace csharp p field initial cubic storedX root state
  have hx := x_read_closed csharp p height width oneLt within initial storedX initialValid degreeBound wide storedBound state valid
  have hxp := power_closed csharp p height width exponentBits oneLt within initial t.x.value initialValid degreeBound (by omega) hx.1 field fieldBound t.x.state hx.2.1
  have hxpp := power_closed csharp p height width exponentBits oneLt within initial t.xP.value initialValid degreeBound (by omega) hxp.1 field fieldBound t.xP.state hxp.2.1
  have hf := load_bounded csharp p height width (by omega) within initial cubic degreeBound cubicBound t.xPP.state hxpp.2.1
  have fcost := load_cost_bound csharp p height width oneLt within initial cubic initialValid degreeBound (by omega) cubicBound t.xPP.state hxpp.2.1
  have optional : (if t.xPP.state.cubic.isSome then 2 else missBudget height initial.length width) ≤ missBudget height initial.length width+2 := by split <;> omega
  have halfBound : ((field-1)/2).size ≤ exponentBits :=
    (Nat.size_le.mpr (lt_of_le_of_lt ((Nat.div_le_self (field-1) 2).trans (Nat.sub_le field 1)) (Nat.size_le.mp fieldBound)))
  have hh := power_closed csharp p height width exponentBits oneLt within initial t.cubic.value initialValid degreeBound (by omega) hf.1 ((field-1)/2) halfBound t.cubic.state hf.2
  have hhp := power_closed csharp p height width exponentBits oneLt within initial t.half.value initialValid degreeBound (by omega) hh.1 field fieldBound t.half.state hh.2.1
  have hs := multiply_closed csharp p height width oneLt within initial initialValid degreeBound (by omega) t.half.value t.halfP.value t.halfP.state hh.1 hhp.1 hhp.2.1
  have empty : Bounded height width [] := ⟨by change (0:Nat) ≤ width; omega,by intro cell member; exact False.elim (List.not_mem_nil member)⟩
  have hyp := SchoofProjectionWork.execute_closed csharp p height width oneLt within initial initialValid degreeBound (by omega) root rootBound ([],t.half.value) ⟨empty,hh.1⟩ t.second.state hs.2.1
  have hypp := SchoofProjectionWork.execute_closed csharp p height width oneLt within initial initialValid degreeBound (by omega) root rootBound ([],t.second.value) ⟨empty,hs.1⟩ t.yP.state hyp.2.1
  exact ⟨hx,hxp,hxpp,⟨hf.1,hf.2,fcost.trans optional⟩,hh,hhp,hs,hyp,hypp⟩

theorem state_correct (csharp : Bool) (p field : Nat) [Fact (Nat.Prime p)] (initial cubic storedX : List Int)
    (initialValid : Canonical p initial) (root : Option (List Int)) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (execute csharp p field initial cubic storedX root state).state := by
  let t := trace csharp p field initial cubic storedX root state
  have hx := x_read_correct csharp p initial cubic storedX state correct
  have hxp := power_correct csharp p initial cubic t.x.value field t.x.state hx
  have hxpp := power_correct csharp p initial cubic t.xP.value field t.xP.state hxp
  have hf := load_correct csharp p initial cubic initialValid t.xPP.state hxpp
  have hh := power_correct csharp p initial cubic t.cubic.value ((field-1)/2) t.cubic.state hf
  have hhp := power_correct csharp p initial cubic t.half.value field t.half.state hh
  have hs := multiply_correct csharp p initial cubic t.half.value t.halfP.value t.halfP.state hhp
  have hyp := SchoofProjectionWork.execute_correct csharp p initial cubic root ([],t.half.value) t.second.state hs
  exact SchoofProjectionWork.execute_correct csharp p initial cubic root ([],t.second.value) t.yP.state hyp

def scalarBudget (exponentBits : Nat) : Nat := (exponentBits+2)^2+2*(exponentBits+3)^2+9

theorem scalar_cost_bound (field exponentBits : Nat) (within : field.size ≤ exponentBits) :
    scalarCost field ≤ scalarBudget exponentBits := by
  have a := SchoofSubtractionRowWork.charge_of_sizes (field:Int) 2 exponentBits 2 within (by decide)
  have b := SchoofSubtractionRowWork.charge_of_sizes (field:Int) 1 exponentBits 1 within (by decide)
  have smaller : (field-1).size ≤ exponentBits :=
    Nat.size_le.mpr (lt_of_le_of_lt (Nat.sub_le field 1) (Nat.size_le.mp within))
  have c := SchoofSubtractionRowWork.charge_of_sizes ((field-1:Nat):Int) 2 exponentBits 2 smaller (by decide)
  unfold scalarCost scalarBudget
  norm_num only [Nat.add_assoc] at a b c
  omega

def budget (height degree width exponentBits : Nat) : Nat :=
  reductionBudget height degree width+4*SchoofCachedPowerWork.budget height degree width exponentBits+
    SchoofModularProductWork.budget height degree width+2*SchoofProjectionWork.budget height degree width+
      scalarBudget exponentBits+14

theorem cost_potential (csharp : Bool) (p field height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (fieldBound : field.size ≤ exponentBits) (initial cubic storedX : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (storedBound : Bounded height width storedX)
    (root : Option (List Int)) (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    (execute csharp p field initial cubic storedX root state).cost+
        potential height initial.length width (execute csharp p field initial cubic storedX root state).state ≤
      budget height initial.length width exponentBits+potential height initial.length width state := by
  let t := trace csharp p field initial cubic storedX root state
  obtain ⟨hx,hxp,hxpp,hf,hh,hhp,hs,hyp,hypp⟩ := trace_closed csharp p field height width exponentBits oneLt within fieldBound
    initial cubic storedX initialValid degreeBound wide cubicBound storedBound root rootBound state valid
  have fill := load_potential csharp p height width oneLt within initial cubic initialValid degreeBound (by omega) cubicBound t.xPP.state hxpp.2.1
  have before : potential height initial.length width t.xPP.state=potential height initial.length width state := by cases csharp <;> rfl
  have after : potential height initial.length width t.yPP.state=potential height initial.length width t.cubic.state := by
    rw [show t.yPP.state=(SchoofProjectionWork.execute csharp p initial root ([],t.second.value) t.yP.state).state from rfl,
      SchoofProjectionWork.execute_potential,
      show t.yP.state=(SchoofProjectionWork.execute csharp p initial root ([],t.half.value) t.second.state).state from rfl,
      SchoofProjectionWork.execute_potential]
    rfl
  change t.cubic.cost+potential height initial.length width t.cubic.state ≤ 2+potential height initial.length width t.xPP.state at fill
  rw [before] at fill
  change t.x.cost+t.xP.cost+t.xPP.cost+t.cubic.cost+t.half.cost+t.halfP.cost+t.second.cost+t.yP.cost+t.yPP.cost+
    scalarCost field+12+potential height initial.length width t.yPP.state ≤ _
  rw [after]
  have scalar := scalar_cost_bound field exponentBits fieldBound
  have a := hx.2.2
  have b := hxp.2.2
  have c := hxpp.2.2
  have d := hh.2.2
  have e := hhp.2.2
  have f := hs.2.2
  have g := hyp.2.2
  have h := hypp.2.2
  unfold budget
  dsimp only [t] at *
  omega

theorem cost_bound (csharp : Bool) (p field height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (fieldBound : field.size ≤ exponentBits) (initial cubic storedX : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (storedBound : Bounded height width storedX)
    (root : Option (List Int)) (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    (execute csharp p field initial cubic storedX root state).cost ≤
      budget height initial.length width exponentBits+potential height initial.length width state := by
  have actual := cost_potential csharp p field height width exponentBits oneLt within fieldBound initial cubic storedX initialValid degreeBound wide cubicBound storedBound root rootBound state valid
  omega

theorem state_bounded (csharp : Bool) (p field height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (fieldBound : field.size ≤ exponentBits) (initial cubic storedX : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (storedBound : Bounded height width storedX)
    (root : Option (List Int)) (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    BoundedState p height width (execute csharp p field initial cubic storedX root state).state :=
  (trace_closed csharp p field height width exponentBits oneLt within fieldBound initial cubic storedX initialValid degreeBound wide cubicBound storedBound root rootBound state valid).2.2.2.2.2.2.2.2.2.1


def BoundedPoint (height width : Nat) (point : SchoofProjective.Point Value) : Prop :=
  BoundedValue height width point.x ∧ BoundedValue height width point.y ∧ BoundedValue height width point.z

theorem images_bounded (csharp : Bool) (p field height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (fieldBound : field.size ≤ exponentBits) (initial cubic storedX : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (storedBound : Bounded height width storedX)
    (root : Option (List Int)) (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    BoundedPoint height width (execute csharp p field initial cubic storedX root state).value.1 ∧
      BoundedPoint height width (execute csharp p field initial cubic storedX root state).value.2 := by
  obtain ⟨_,hxp,hxpp,_,_,_,_,hyp,hypp⟩ := trace_closed csharp p field height width exponentBits oneLt within fieldBound
    initial cubic storedX initialValid degreeBound wide cubicBound storedBound root rootBound state valid
  have empty : Bounded height width [] := ⟨by change (0:Nat) ≤ width; omega,by intro cell member; exact False.elim (List.not_mem_nil member)⟩
  have one := SchoofPairPowerWork.one_bounded p height width oneLt within (by omega)
  exact ⟨⟨⟨hxp.1,empty⟩,hyp.1,one⟩,⟨⟨hxpp.1,empty⟩,hypp.1,one⟩⟩

theorem cubic_ready (csharp : Bool) (p field : Nat) (initial cubic storedX : List Int) (root : Option (List Int)) (state : State) :
    (execute csharp p field initial cubic storedX root state).state.cubic.isSome=true := by
  let t := trace csharp p field initial cubic storedX root state
  have same : (execute csharp p field initial cubic storedX root state).state.cubic=t.cubic.state.cubic := by
    cases root <;> cases csharp <;> rfl
  rw [same]
  change (load csharp p initial cubic t.xPP.state).state.cubic.isSome=true
  rw [load_ready]
  rfl

def powerRounds (csharp : Bool) (p field : Nat) (initial cubic storedX : List Int) (root : Option (List Int)) (state : State) : Nat :=
  let t := trace csharp p field initial cubic storedX root state
  (SchoofCachedPowerWork.power csharp p initial field t.x.value t.x.state.cache).rounds+
    (SchoofCachedPowerWork.power csharp p initial field t.xP.value t.xP.state.cache).rounds+
    (SchoofCachedPowerWork.power csharp p initial ((field-1)/2) t.cubic.value t.cubic.state.cache).rounds+
    (SchoofCachedPowerWork.power csharp p initial field t.half.value t.half.state.cache).rounds

theorem rounds_exact (csharp : Bool) (p field : Nat) (initial cubic storedX : List Int) (root : Option (List Int)) (state : State) :
    powerRounds csharp p field initial cubic storedX root state=3*field.size+((field-1)/2).size := by
  simp only [powerRounds,SchoofCachedPowerWork.rounds_exact]
  omega

def powerCalls (csharp : Bool) (p field : Nat) (initial cubic storedX : List Int) (root : Option (List Int)) (state : State) : Nat :=
  let t := trace csharp p field initial cubic storedX root state
  (SchoofCachedPowerWork.power csharp p initial field t.x.value t.x.state.cache).calls+
    (SchoofCachedPowerWork.power csharp p initial field t.xP.value t.xP.state.cache).calls+
    (SchoofCachedPowerWork.power csharp p initial ((field-1)/2) t.cubic.value t.cubic.state.cache).calls+
    (SchoofCachedPowerWork.power csharp p initial field t.half.value t.half.state.cache).calls

theorem calls_exact (csharp : Bool) (p field : Nat) (initial cubic storedX : List Int) (root : Option (List Int)) (state : State) :
    powerCalls csharp p field initial cubic storedX root state=
      3*(field.size+SchoofBinaryPowerWork.ones field)+((field-1)/2).size+SchoofBinaryPowerWork.ones ((field-1)/2) := by
  simp only [powerCalls,SchoofCachedPowerWork.calls_exact]
  omega
end Cryptopals.SchoofFrobeniusWork
