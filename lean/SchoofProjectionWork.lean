import SchoofPreparationPrimitivesWork

set_option autoImplicit false

/-! Literal two-reduction projection and its optional signed-root branch.
C# reduces the root again on each call; Python reads its stored root.
Both branches retain every source call and the full cache state. -/
namespace Cryptopals.SchoofProjectionWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SchoofPairProductWork

def rootRead (csharp : Bool) (p : Nat) (initial root : List Int) (state : State) : SchoofPreparationPrimitivesWork.Call :=
  if csharp then reduce csharp p initial root state else ⟨root,state,2⟩

theorem root_read_closed (csharp : Bool) (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial root : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0 < width) (rootBound : Bounded height width root) (state : State) (valid : BoundedState p height width state) :
    Bounded height width (rootRead csharp p initial root state).value ∧
      BoundedState p height width (rootRead csharp p initial root state).state ∧
      (rootRead csharp p initial root state).cost ≤ reductionBudget height initial.length width := by
  cases csharp
  · exact ⟨rootBound,valid,by change 2 ≤ _; unfold reductionBudget; omega⟩
  · exact reduce_closed true p height width oneLt within initial root initialValid degreeBound widthPositive rootBound state valid

theorem root_read_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic root : List Int)
    (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (rootRead csharp p initial root state).state := by
  cases csharp
  · exact correct
  · exact reduce_correct true p initial cubic root state correct

def execute (csharp : Bool) (p : Nat) (initial : List Int) (root : Option (List Int)) (value : Value) (state : State) :
    SchoofBinaryPowerWork.Step Value State :=
  let constant := reduce csharp p initial value.1 state
  let linear := reduce csharp p initial value.2 constant.state
  match root with
  | none => ⟨(constant.value,linear.value),linear.state,constant.cost+linear.cost+4⟩
  | some root =>
      let prepared := rootRead csharp p initial root linear.state
      let multiplied := multiply csharp p initial linear.value prepared.value prepared.state
      let added := add csharp p initial constant.value multiplied.value multiplied.state
      ⟨(added.value,[]),added.state,constant.cost+linear.cost+prepared.cost+multiplied.cost+added.cost+6⟩

def budget (height degree width : Nat) : Nat :=
  3*reductionBudget height degree width+SchoofModularProductWork.budget height degree width+SchoofModularSumWork.budget height degree width+6

theorem execute_closed (csharp : Bool) (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0 < width) (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values)
    (value : Value) (valueBound : BoundedValue height width value) (state : State) (valid : BoundedState p height width state) :
    BoundedValue height width (execute csharp p initial root value state).value ∧
      BoundedState p height width (execute csharp p initial root value state).state ∧
      (execute csharp p initial root value state).cost ≤ budget height initial.length width := by
  let constant := reduce csharp p initial value.1 state
  let linear := reduce csharp p initial value.2 constant.state
  have hc := reduce_closed csharp p height width oneLt within initial value.1 initialValid degreeBound widthPositive valueBound.1 state valid
  have hl := reduce_closed csharp p height width oneLt within initial value.2 initialValid degreeBound widthPositive valueBound.2 constant.state hc.2.1
  cases root with
  | none =>
      refine ⟨⟨hc.1,hl.1⟩,hl.2.1,?_⟩
      change constant.cost+linear.cost+4 ≤ _
      have c : constant.cost ≤ reductionBudget height initial.length width := hc.2.2
      have l : linear.cost ≤ reductionBudget height initial.length width := hl.2.2
      unfold budget
      omega
  | some root =>
      let prepared := rootRead csharp p initial root linear.state
      let multiplied := multiply csharp p initial linear.value prepared.value prepared.state
      let added := add csharp p initial constant.value multiplied.value multiplied.state
      have hr := root_read_closed csharp p height width oneLt within initial root initialValid degreeBound widthPositive (rootBound root rfl) linear.state hl.2.1
      have hm := multiply_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive linear.value prepared.value prepared.state hl.1 hr.1 hr.2.1
      have ha := add_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive constant.value multiplied.value multiplied.state hc.1 hm.1 hm.2.1
      refine ⟨⟨ha.1,⟨by change (0:Nat) ≤ width; omega,by intro cell member; exact False.elim (List.not_mem_nil member)⟩⟩,ha.2.1,?_⟩
      change constant.cost+linear.cost+prepared.cost+multiplied.cost+added.cost+6 ≤ _
      have c : constant.cost ≤ reductionBudget height initial.length width := hc.2.2
      have l : linear.cost ≤ reductionBudget height initial.length width := hl.2.2
      have r : prepared.cost ≤ reductionBudget height initial.length width := hr.2.2
      have m : multiplied.cost ≤ SchoofModularProductWork.budget height initial.length width := hm.2.2
      have a : added.cost ≤ SchoofModularSumWork.budget height initial.length width := ha.2.2
      unfold budget
      omega

theorem execute_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (root : Option (List Int)) (value : Value) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (execute csharp p initial root value state).state := by
  let constant := reduce csharp p initial value.1 state
  let linear := reduce csharp p initial value.2 constant.state
  have hc := reduce_correct csharp p initial cubic value.1 state correct
  have hl := reduce_correct csharp p initial cubic value.2 constant.state hc
  cases root with
  | none => exact hl
  | some root =>
      let prepared := rootRead csharp p initial root linear.state
      let multiplied := multiply csharp p initial linear.value prepared.value prepared.state
      have hr := root_read_correct csharp p initial cubic root linear.state hl
      have hm := multiply_correct csharp p initial cubic linear.value prepared.value prepared.state hr
      exact add_correct csharp p initial cubic constant.value multiplied.value multiplied.state hm

theorem execute_potential (csharp : Bool) (p height degree width : Nat) (initial : List Int)
    (root : Option (List Int)) (value : Value) (state : State) :
    potential height degree width (execute csharp p initial root value state).state=potential height degree width state := by
  cases root <;> cases csharp <;> rfl

theorem execute_canonical (csharp : Bool) (p : Nat) (positive : 0 < p) (initial : List Int)
    (root : Option (List Int)) (value : Value) (state : State) :
    SchoofPairPowerWork.CanonicalValue p (execute csharp p initial root value state).value := by
  cases root with
  | none => exact ⟨reduce_canonical csharp p positive initial _ _,reduce_canonical csharp p positive initial _ _⟩
  | some root => exact ⟨SchoofModularSumWork.value_canonical csharp p positive initial _ _ _,rfl⟩

theorem execute_length (csharp : Bool) (p : Nat) (initial : List Int)
    (root : Option (List Int)) (value : Value) (state : State) :
    (execute csharp p initial root value state).value.1.length ≤ initial.length ∧
      (execute csharp p initial root value state).value.2.length ≤ initial.length := by
  cases root with
  | none => exact ⟨reduce_length csharp p initial _ _,reduce_length csharp p initial _ _⟩
  | some root => exact ⟨SchoofModularSumWork.value_length csharp p initial _ _ _,Nat.zero_le _⟩

theorem manual_fixed (p : Nat) [Fact (Nat.Prime p)] (initial value : List Int) (initialValid : Canonical p initial)
    (normalized : normalizeFieldArray p value=value) (length : value.length ≤ initial.length) :
    SchoofCubicCacheWork.manual p initial value=value := by
  have actual := SchoofReductionDispatchWork.schoolbook_correct true p initial value initialValid
  rw [SchoofCachedPowerWork.small_fixed p initial value length] at actual
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ actual
  simpa only [SchoofCubicCacheWork.manual,SchoofReductionWrapperWork.result_canonical p (Fact.out : Nat.Prime p).pos,normalized] using same

theorem root_read_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic root : List Int)
    (initialValid : Canonical p initial) (ready : csharp=false → normalizeFieldArray p root=root ∧ root.length ≤ initial.length)
    (state : State) (correct : Correct p initial cubic state) :
    (rootRead csharp p initial root state).value=SchoofCubicCacheWork.manual p initial root := by
  cases csharp
  · exact (manual_fixed p initial root initialValid (ready rfl).1 (ready rfl).2).symm
  · exact reduce_manual true p initial cubic root initialValid state correct

def manual (p : Nat) (initial : List Int) (root : Option (List Int)) (value : Value) : Value :=
  let constant := SchoofCubicCacheWork.manual p initial value.1
  let linear := SchoofCubicCacheWork.manual p initial value.2
  match root with
  | none => (constant,linear)
  | some root => (SchoofModularSumWork.manual p initial constant
      (SchoofModularProductWork.manual p initial linear (SchoofCubicCacheWork.manual p initial root)),[])

theorem execute_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : Option (List Int)) (ready : ∀ values, root=some values → csharp=false →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (value : Value) (state : State) (correct : Correct p initial cubic state) :
    (execute csharp p initial root value state).value=manual p initial root value := by
  let constant := reduce csharp p initial value.1 state
  let linear := reduce csharp p initial value.2 constant.state
  have hc := reduce_correct csharp p initial cubic value.1 state correct
  have hl := reduce_correct csharp p initial cubic value.2 constant.state hc
  have vc := reduce_manual csharp p initial cubic value.1 initialValid state correct
  have vl := reduce_manual csharp p initial cubic value.2 initialValid constant.state hc
  change constant.value=SchoofCubicCacheWork.manual p initial value.1 at vc
  change linear.value=SchoofCubicCacheWork.manual p initial value.2 at vl
  cases root with
  | none =>
      change (constant.value,linear.value)=_
      rw [vc,vl]
      rfl
  | some root =>
      let prepared := rootRead csharp p initial root linear.state
      let multiplied := multiply csharp p initial linear.value prepared.value prepared.state
      have hr := root_read_correct csharp p initial cubic root linear.state hl
      have hm := multiply_correct csharp p initial cubic linear.value prepared.value prepared.state hr
      have vr := root_read_manual csharp p initial cubic root initialValid (ready root rfl) linear.state hl
      have vm := multiply_manual csharp p initial cubic linear.value prepared.value initialValid prepared.state hr
      change prepared.value=SchoofCubicCacheWork.manual p initial root at vr
      change multiplied.value=SchoofModularProductWork.manual p initial linear.value prepared.value at vm
      change ((add csharp p initial constant.value multiplied.value multiplied.state).value,[])=_
      rw [add_manual csharp p initial cubic constant.value multiplied.value initialValid multiplied.state hm,vc,vm,vl,vr]
      rfl

theorem manual_at (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K)
    (initial : List Int) (initialValid : Canonical p initial)
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (root : Option (List Int)) (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (value : Value) :
    SchoofPairPowerMeaning.evaluatePair p hom x y (manual p initial root value)=
      SchoofPairPowerMeaning.evaluatePair p hom x y value := by
  cases root with
  | none =>
      simp only [manual,SchoofPairPowerMeaning.evaluatePair,
        SchoofPairPowerMeaning.cubic_at p hom x initial _ initialValid modulusRoot]
  | some root =>
      simp only [manual,SchoofPairPowerMeaning.evaluatePair,
        SchoofPairPowerMeaning.sum_at p hom x initial initialValid modulusRoot,
        SchoofPairPowerMeaning.product_at p hom x initial initialValid modulusRoot,
        SchoofPairPowerMeaning.cubic_at p hom x initial _ initialValid modulusRoot,
        rootMeaning root rfl]
      have empty : SchoofPairPowerMeaning.polyAt p hom x []=0 := by
        simp [SchoofPairPowerMeaning.polyAt,denote,castCoefficients,SchoofTorsionRing.fromCoefficients_empty]
      rw [empty,zero_mul,add_zero]

end Cryptopals.SchoofProjectionWork
