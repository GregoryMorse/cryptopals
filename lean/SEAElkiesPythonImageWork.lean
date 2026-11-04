import SchoofFrobeniusWork

set_option autoImplicit false

/-! The Python Elkies scan prepares one Frobenius image with two ordinary
polynomial powers and one projection. Its cubic is already stored by the
component constructor. This is not the classical four-power preparation. -/
namespace Cryptopals.SEAElkiesPythonImageWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SchoofPairProductWork

abbrev Point := SchoofProjective.Point Value

structure Trace where
  xP : SchoofPreparationPrimitivesWork.Call
  half : SchoofPreparationPrimitivesWork.Call
  yP : SchoofBinaryPowerWork.Step Value State

def trace (p field : Nat) (initial storedX storedF : List Int)
    (root : Option (List Int)) (state : State) : Trace :=
  let xP := power false p initial storedX field state
  let half := power false p initial storedF ((field-1)/2) xP.state
  let yP := SchoofProjectionWork.execute false p initial root ([],half.value) half.state
  ⟨xP,half,yP⟩

def scalarCost (field : Nat) : Nat :=
  SchoofSchoolbookWork.charge field 1+
    SchoofSchoolbookWork.charge (field-1 : Nat) 2+8

def execute (p field : Nat) (initial storedX storedF : List Int)
    (root : Option (List Int)) (state : State) : SchoofBinaryPowerWork.Step Point State :=
  let t := trace p field initial storedX storedF root state
  ⟨⟨(t.xP.value,[]),t.yP.value,SchoofPairPowerWork.one⟩,t.yP.state,
    t.xP.cost+t.half.cost+t.yP.cost+scalarCost field+6⟩

def scalarBudget (exponentBits : Nat) : Nat :=
  (exponentBits+2)^2+(exponentBits+3)^2+8

theorem scalar_cost_bound (field exponentBits : Nat) (within : field.size ≤ exponentBits) :
    scalarCost field ≤ scalarBudget exponentBits := by
  have sub := SchoofSubtractionRowWork.charge_of_sizes (field:Int) 1 exponentBits 1 within (by decide)
  have smaller : (field-1).size ≤ exponentBits :=
    Nat.size_le.mpr (lt_of_le_of_lt (Nat.sub_le field 1) (Nat.size_le.mp within))
  have div := SchoofSubtractionRowWork.charge_of_sizes ((field-1:Nat):Int) 2 exponentBits 2 smaller (by decide)
  unfold scalarCost scalarBudget
  norm_num only [Nat.add_assoc] at sub div
  omega

def budget (height degree width exponentBits : Nat) : Nat :=
  2*SchoofCachedPowerWork.budget height degree width exponentBits+
    SchoofProjectionWork.budget height degree width+scalarBudget exponentBits+6

theorem trace_closed (p field height width exponentBits : Nat)
    (oneLt : 1 < p) (within : p < 2^height) (fieldBound : field.size ≤ exponentBits)
    (initial storedX storedF : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (widthPositive : 0 < width)
    (xBound : Bounded height width storedX) (fBound : Bounded height width storedF)
    (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    let t := trace p field initial storedX storedF root state
    SchoofFrobeniusWork.Good p height width
      (SchoofCachedPowerWork.budget height initial.length width exponentBits) t.xP ∧
    SchoofFrobeniusWork.Good p height width
      (SchoofCachedPowerWork.budget height initial.length width exponentBits) t.half ∧
    SchoofFrobeniusWork.GoodPair p height width
      (SchoofProjectionWork.budget height initial.length width) t.yP := by
  let t := trace p field initial storedX storedF root state
  have hx := power_closed false p height width exponentBits oneLt within initial storedX
    initialValid degreeBound widthPositive xBound field fieldBound state valid
  have halfBound : ((field-1)/2).size ≤ exponentBits :=
    Nat.size_le.mpr (lt_of_le_of_lt
      ((Nat.div_le_self (field-1) 2).trans (Nat.sub_le field 1)) (Nat.size_le.mp fieldBound))
  have hh := power_closed false p height width exponentBits oneLt within initial storedF
    initialValid degreeBound widthPositive fBound ((field-1)/2) halfBound t.xP.state hx.2.1
  have empty : Bounded height width [] := ⟨Nat.zero_le _,by intro cell member; cases member⟩
  have hy := SchoofProjectionWork.execute_closed false p height width oneLt within initial
    initialValid degreeBound widthPositive root rootBound ([],t.half.value) ⟨empty,hh.1⟩
    t.half.state hh.2.1
  exact ⟨hx,hh,hy⟩

theorem state_correct (p field : Nat) [Fact (Nat.Prime p)]
    (initial cubic storedX storedF : List Int) (root : Option (List Int))
    (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (execute p field initial storedX storedF root state).state := by
  let t := trace p field initial storedX storedF root state
  have hx := power_correct false p initial cubic storedX field state correct
  have hh := power_correct false p initial cubic storedF ((field-1)/2) t.xP.state hx
  exact SchoofProjectionWork.execute_correct false p initial cubic root ([],t.half.value)
    t.half.state hh

theorem potential_fixed (p field height degree width : Nat)
    (initial storedX storedF : List Int) (root : Option (List Int)) (state : State) :
    potential height degree width (execute p field initial storedX storedF root state).state=
      potential height degree width state := by
  cases root <;> rfl

theorem cost_bound (p field height width exponentBits : Nat)
    (oneLt : 1 < p) (within : p < 2^height) (fieldBound : field.size ≤ exponentBits)
    (initial storedX storedF : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (widthPositive : 0 < width)
    (xBound : Bounded height width storedX) (fBound : Bounded height width storedF)
    (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    (execute p field initial storedX storedF root state).cost ≤
      budget height initial.length width exponentBits := by
  let t := trace p field initial storedX storedF root state
  obtain ⟨hx,hh,hy⟩ := trace_closed p field height width exponentBits oneLt within fieldBound
    initial storedX storedF initialValid degreeBound widthPositive xBound fBound root rootBound state valid
  have a := hx.2.2
  have b := hh.2.2
  have c := hy.2.2
  have d := scalar_cost_bound field exponentBits fieldBound
  change t.xP.cost+t.half.cost+t.yP.cost+scalarCost field+6 ≤ _
  unfold budget
  dsimp only [t] at *
  omega

theorem output_bounded (p field height width exponentBits : Nat)
    (oneLt : 1 < p) (within : p < 2^height) (fieldBound : field.size ≤ exponentBits)
    (initial storedX storedF : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (widthPositive : 0 < width)
    (xBound : Bounded height width storedX) (fBound : Bounded height width storedF)
    (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    let result := execute p field initial storedX storedF root state
    BoundedValue height width result.value.x ∧ BoundedValue height width result.value.y ∧
      BoundedValue height width result.value.z ∧ BoundedState p height width result.state := by
  obtain ⟨hx,_,hy⟩ := trace_closed p field height width exponentBits oneLt within fieldBound
    initial storedX storedF initialValid degreeBound widthPositive xBound fBound root rootBound state valid
  have empty : Bounded height width [] := ⟨Nat.zero_le _,by intro cell member; cases member⟩
  exact ⟨⟨hx.1,empty⟩,hy.1,SchoofPairPowerWork.one_bounded p height width oneLt within widthPositive,hy.2.1⟩

theorem output_canonical (p field : Nat) [Fact (Nat.Prime p)]
    (initial storedX storedF : List Int) (root : Option (List Int)) (state : State) :
    let result := execute p field initial storedX storedF root state
    SchoofPairPowerWork.CanonicalValue p result.value.x ∧
      SchoofPairPowerWork.CanonicalValue p result.value.y ∧
      SchoofPairPowerWork.CanonicalValue p result.value.z := by
  exact ⟨⟨power_canonical false p initial storedX field state,rfl⟩,
    SchoofProjectionWork.execute_canonical false p (Fact.out : Nat.Prime p).pos initial root _ _,
    ⟨SchoofCachedPowerWork.one_normalized p,rfl⟩⟩

end Cryptopals.SEAElkiesPythonImageWork
