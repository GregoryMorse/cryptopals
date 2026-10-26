import SchoofPairProductWork

set_option autoImplicit false

/-! Exact pair powers: both source policies, arbitrary signed components,
literal exponent-zero identity, real cache threading and a telescoping
first-cubic-fill charge. The final unused square remains in the schedule. -/
namespace Cryptopals.SchoofPairPowerWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofCubicCacheWork SchoofPairProductWork

def one : Value := ([1],[])

def power (csharp : Bool) (p : Nat) (initial cubic : List Int) (exponent : Nat)
    (value : Value) (state : State) : SchoofBinaryPowerWork.Report Value State :=
  SchoofBinaryPowerWork.loop (step csharp p initial cubic) exponent one value state

theorem zero_exact (csharp : Bool) (p : Nat) (initial cubic : List Int) (value : Value) (state : State) :
    power csharp p initial cubic 0 value state=⟨one,value,state,0,0,1⟩ :=
  SchoofBinaryPowerWork.zero_exact _ _ _ _

theorem rounds_exact (csharp : Bool) (p : Nat) (initial cubic : List Int) (exponent : Nat) (value : Value) (state : State) :
    (power csharp p initial cubic exponent value state).rounds=exponent.size :=
  SchoofBinaryPowerWork.rounds_exact _ _ _ _ _

theorem calls_exact (csharp : Bool) (p : Nat) (initial cubic : List Int) (exponent : Nat) (value : Value) (state : State) :
    (power csharp p initial cubic exponent value state).calls=exponent.size+SchoofBinaryPowerWork.ones exponent :=
  SchoofBinaryPowerWork.calls_exact _ _ _ _ _

theorem state_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (exponent : Nat) (value : Value) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (power csharp p initial cubic exponent value state).state :=
  SchoofBinaryPowerWork.state_preserved (step csharp p initial cubic) (Correct p initial cubic)
    (step_correct csharp p initial cubic initialValid) exponent one value state correct

theorem erases (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (exponent : Nat) (value : Value) (state : State) (correct : Correct p initial cubic state) :
    (power csharp p initial cubic exponent value state).value=
      SchoofSourceBinaryPower.loop (manual p initial cubic) exponent one value :=
  SchoofBinaryPowerWork.erases (step csharp p initial cubic) (manual p initial cubic) (Correct p initial cubic)
    (step_correct csharp p initial cubic initialValid)
    (fun left right state => value_manual csharp p initial cubic initialValid left right state)
    exponent one value state correct

theorem policies_agree (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (exponent : Nat) (value : Value) (python csharp : State)
    (pythonCorrect : Correct p initial cubic python) (csharpCorrect : Correct p initial cubic csharp) :
    (power false p initial cubic exponent value python).value=
      (power true p initial cubic exponent value csharp).value := by
  rw [erases false p initial cubic initialValid exponent value python pythonCorrect,
    erases true p initial cubic initialValid exponent value csharp csharpCorrect]

theorem one_bounded (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height) (widthPositive : 0 < width) :
    BoundedValue height width one := by
  exact ⟨SchoofCachedPowerWork.seed_bounded p height width oneLt within widthPositive,
    ⟨by change (0:Nat) ≤ width; omega,by intro cell member; exact False.elim (List.not_mem_nil member)⟩⟩

theorem bounded_cost (csharp : Bool) (p height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0 < width) (cubicBound : Bounded height width cubic)
    (exponent : Nat) (exponentBound : exponent.size ≤ exponentBits) (value : Value) (valueBound : BoundedValue height width value)
    (state : State) (stateBound : BoundedState p height width state) :
    let final := power csharp p initial cubic exponent value state
    BoundedValue height width final.value ∧ BoundedValue height width final.base ∧ BoundedState p height width final.state ∧
      final.cost+potential height initial.length width final.state ≤
        final.calls*unitBudget height initial.length width+exponent.size*SchoofBinaryPowerWork.bitBudget exponentBits+1+
          potential height initial.length width state :=
  SchoofBinaryPotentialWork.bounded_cost (step csharp p initial cubic) (BoundedValue height width) (BoundedState p height width)
    (potential height initial.length width) (unitBudget height initial.length width) exponentBits
    (step_closed csharp p height width oneLt within initial cubic initialValid degreeBound widthPositive cubicBound)
    exponent exponentBound one value state (one_bounded p height width oneLt within widthPositive) valueBound stateBound

def cost (csharp : Bool) (p : Nat) (initial cubic : List Int) (exponent : Nat) (value : Value) (state : State) : Nat :=
  (power csharp p initial cubic exponent value state).cost+SchoofSchoolbookWork.charge exponent 0+2

def budget (height degree width exponentBits : Nat) : Nat :=
  exponentBits*(2*unitBudget height degree width+SchoofBinaryPowerWork.bitBudget exponentBits)+(exponentBits+1)^2+3

theorem cost_potential (csharp : Bool) (p height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0 < width) (cubicBound : Bounded height width cubic)
    (exponent : Nat) (exponentBound : exponent.size ≤ exponentBits) (value : Value) (valueBound : BoundedValue height width value)
    (state : State) (stateBound : BoundedState p height width state) :
    cost csharp p initial cubic exponent value state+
        potential height initial.length width (power csharp p initial cubic exponent value state).state ≤
      budget height initial.length width exponentBits+potential height initial.length width state := by
  have loopWork := SchoofBinaryPotentialWork.uniform_cost (step csharp p initial cubic) (BoundedValue height width) (BoundedState p height width)
    (potential height initial.length width) (unitBudget height initial.length width) exponentBits
    (step_closed csharp p height width oneLt within initial cubic initialValid degreeBound widthPositive cubicBound)
    exponent exponentBound one value state (one_bounded p height width oneLt within widthPositive) valueBound stateBound
  have argument := SchoofSubtractionRowWork.charge_of_sizes (exponent:Int) 0 exponentBits 0 exponentBound (by decide)
  simp only [Nat.add_zero] at argument
  unfold cost budget
  change (power csharp p initial cubic exponent value state).cost+
    potential height initial.length width (power csharp p initial cubic exponent value state).state ≤ _ at loopWork
  omega

theorem cost_bound (csharp : Bool) (p height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0 < width) (cubicBound : Bounded height width cubic)
    (exponent : Nat) (exponentBound : exponent.size ≤ exponentBits) (value : Value) (valueBound : BoundedValue height width value)
    (state : State) (stateBound : BoundedState p height width state) :
    cost csharp p initial cubic exponent value state ≤
      budget height initial.length width exponentBits+potential height initial.length width state := by
  have actual := cost_potential csharp p height width exponentBits oneLt within initial cubic initialValid degreeBound widthPositive cubicBound
    exponent exponentBound value valueBound state stateBound
  omega

def CanonicalValue (p : Nat) (value : Value) : Prop :=
  normalizeFieldArray p value.1=value.1 ∧ normalizeFieldArray p value.2=value.2

theorem step_canonical (csharp : Bool) (p : Nat) (positive : 0 < p) (initial cubic : List Int) (left right : Value) (state : State) :
    CanonicalValue p (step csharp p initial cubic left right state).value := by
  exact ⟨SchoofModularSumWork.value_canonical csharp p positive initial _ _ _,
    SchoofModularSumWork.value_canonical csharp p positive initial _ _ _⟩

theorem value_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) (exponent : Nat) (value : Value) (state : State) :
    CanonicalValue p (power csharp p initial cubic exponent value state).value := by
  apply SchoofBinaryPowerWork.accumulator_property (step csharp p initial cubic) (CanonicalValue p)
    (step_canonical csharp p (Fact.out : Nat.Prime p).pos initial cubic) exponent one value state
  constructor
  · exact SchoofCachedPowerWork.one_normalized p
  · rfl

theorem step_length (csharp : Bool) (p : Nat) (initial cubic : List Int) (left right : Value) (state : State) :
    (step csharp p initial cubic left right state).value.1.length ≤ initial.length ∧
      (step csharp p initial cubic left right state).value.2.length ≤ initial.length := by
  exact ⟨SchoofModularSumWork.value_length csharp p initial _ _ _,
    SchoofModularSumWork.value_length csharp p initial _ _ _⟩

theorem value_length_positive (csharp : Bool) (p : Nat) (initial cubic : List Int) (exponent : Nat) (positive : 0 < exponent)
    (value : Value) (state : State) :
    (power csharp p initial cubic exponent value state).value.1.length ≤ initial.length ∧
      (power csharp p initial cubic exponent value state).value.2.length ≤ initial.length :=
  SchoofBinaryPowerWork.positive_result_property (step csharp p initial cubic)
    (fun result => result.1.length ≤ initial.length ∧ result.2.length ≤ initial.length)
    (step_length csharp p initial cubic) exponent positive one value state

theorem positive_ready (csharp : Bool) (p : Nat) (initial cubic : List Int) (exponent : Nat) (positive : 0 < exponent)
    (value : Value) (state : State) :
    (power csharp p initial cubic exponent value state).state.cubic.isSome=true := by
  let first := if exponent%2=1 then step csharp p initial cubic one value state else (⟨one,state,0⟩ : SchoofBinaryPowerWork.Step Value State)
  let squared := step csharp p initial cubic value value first.state
  have ready := SchoofBinaryPowerWork.state_preserved (step csharp p initial cubic)
    (fun state => state.cubic.isSome=true)
    (fun left right state _ => step_ready csharp p initial cubic left right state)
    (exponent/2) first.value squared.value squared.state (step_ready csharp p initial cubic value value first.state)
  unfold power
  rw [SchoofBinaryPowerWork.loop,ite_eq_right (by omega : exponent≠0)]
  exact ready

end Cryptopals.SchoofPairPowerWork
