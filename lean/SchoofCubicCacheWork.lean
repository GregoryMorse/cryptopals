import SchoofModularSumWork

set_option autoImplicit false

/-! Exact polynomial cache state plus the source's lazy cubic value.
Python enters with its eagerly reduced cubic present; C# may enter with
an empty lazy slot. Loading the missing cubic performs a real reduction. -/
namespace Cryptopals.SchoofCubicCacheWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofModularProductWork

structure State where
  cache : Cache
  cubic : Option (List Int)

def BoundedState (p height width : Nat) (state : State) : Prop :=
  StateBound p width state.cache ∧ ∀ value, state.cubic=some value → Bounded height width value

def Correct (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) (state : State) : Prop :=
  Reciprocal p initial state.cache ∧ ∀ value, state.cubic=some value →
    normalizeFieldArray p value=value ∧ denote p value=denote p cubic %ₘ denote p (initial++[1])

def multiply (csharp : Bool) (p : Nat) (initial left right : List Int) (state : State) :
    SchoofBinaryPowerWork.Step (List Int) State :=
  let actual := SchoofModularProductWork.step csharp p initial left right state.cache
  ⟨actual.value,⟨actual.state,state.cubic⟩,actual.cost⟩

def add (csharp : Bool) (p : Nat) (initial left right : List Int) (state : State) :
    SchoofBinaryPowerWork.Step (List Int) State :=
  let actual := SchoofModularSumWork.step csharp p initial left right state.cache
  ⟨actual.value,⟨actual.state,state.cubic⟩,actual.cost⟩

theorem multiply_closed (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width) (widthPositive : 0<width)
    (left right : List Int) (state : State) (hl : Bounded height width left) (hr : Bounded height width right)
    (valid : BoundedState p height width state) :
    Bounded height width (multiply csharp p initial left right state).value ∧
      BoundedState p height width (multiply csharp p initial left right state).state ∧
      (multiply csharp p initial left right state).cost ≤ SchoofModularProductWork.budget height initial.length width := by
  have actual := SchoofModularProductWork.step_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    left right state.cache hl hr valid.1
  exact ⟨actual.1,⟨actual.2.1,valid.2⟩,actual.2.2⟩

theorem add_closed (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width) (widthPositive : 0<width)
    (left right : List Int) (state : State) (hl : Bounded height width left) (hr : Bounded height width right)
    (valid : BoundedState p height width state) :
    Bounded height width (add csharp p initial left right state).value ∧
      BoundedState p height width (add csharp p initial left right state).state ∧
      (add csharp p initial left right state).cost ≤ SchoofModularSumWork.budget height initial.length width := by
  have actual := SchoofModularSumWork.step_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    left right state.cache hl hr valid.1
  exact ⟨actual.1,⟨actual.2.1,valid.2⟩,actual.2.2⟩

theorem multiply_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic left right : List Int)
    (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (multiply csharp p initial left right state).state :=
  ⟨SchoofModularProductWork.state_reciprocal csharp p initial left right state.cache correct.1,correct.2⟩

theorem add_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic left right : List Int)
    (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (add csharp p initial left right state).state :=
  ⟨SchoofModularSumWork.state_reciprocal csharp p initial left right state.cache correct.1,correct.2⟩

theorem multiply_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic left right : List Int)
    (initialValid : Canonical p initial) (state : State) (correct : Correct p initial cubic state) :
    (multiply csharp p initial left right state).value=SchoofModularProductWork.manual p initial left right :=
  SchoofModularProductWork.value_eq_manual csharp p initial left right state.cache initialValid correct.1

theorem add_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic left right : List Int)
    (initialValid : Canonical p initial) (state : State) (correct : Correct p initial cubic state) :
    (add csharp p initial left right state).value=SchoofModularSumWork.manual p initial left right :=
  SchoofModularSumWork.value_eq_manual csharp p initial left right state.cache initialValid correct.1

def load (csharp : Bool) (p : Nat) (initial cubic : List Int) (state : State) :
    SchoofBinaryPowerWork.Step (List Int) State :=
  match state.cubic with
  | some value => ⟨value,state,2⟩
  | none =>
      let reduced := SchoofReductionDispatchWork.execute csharp p initial cubic state.cache.values state.cache.positive
      ⟨reduced.values,
        ⟨⟨reduced.cache,SchoofReductionDispatchWork.cache_positive csharp p initial cubic state.cache.values state.cache.positive⟩,
          some reduced.values⟩,
        SchoofReductionDispatchWork.cost csharp p initial cubic state.cache.values state.cache.positive+cubic.length+3⟩

theorem load_ready (csharp : Bool) (p : Nat) (initial cubic : List Int) (state : State) :
    (load csharp p initial cubic state).state.cubic=some (load csharp p initial cubic state).value := by
  cases memo : state.cubic <;> simp only [load,memo]

theorem load_bounded (csharp : Bool) (p height width : Nat) (positive : 0<p) (within : p<2^height)
    (initial cubic : List Int) (degreeBound : initial.length ≤ width) (cubicBound : Bounded height width cubic)
    (state : State) (valid : BoundedState p height width state) :
    Bounded height width (load csharp p initial cubic state).value ∧
      BoundedState p height width (load csharp p initial cubic state).state := by
  cases memo : state.cubic with
  | some value =>
      simp only [load,memo]
      exact ⟨valid.2 value memo,valid⟩
  | none =>
      let reduced := SchoofReductionDispatchWork.execute csharp p initial cubic state.cache.values state.cache.positive
      have valueBound : Bounded height width reduced.values := canonical_bounded p height width within _
        (SchoofPolynomialArrayBounds.canonical_cells p positive _ (SchoofReductionDispatchWork.result_canonical csharp p positive initial cubic state.cache.values state.cache.positive))
        ((SchoofModularProductWork.reducer_length csharp p initial cubic state.cache.values state.cache.positive).trans degreeBound)
      have cacheCanonical := SchoofReductionDispatchWork.cache_canonical csharp p positive initial cubic state.cache.values state.cache.positive valid.1.1
      have cacheLength := SchoofModularProductWork.reducer_cache_limit csharp p (2*width) initial cubic state.cache.values state.cache.positive
        (by have := cubicBound.1; omega) valid.1.2
      simp only [load,memo]
      refine ⟨valueBound,⟨⟨cacheCanonical,cacheLength⟩,?_⟩⟩
      intro value equality
      have same := Option.some.inj equality
      rw [← same]
      exact valueBound

theorem load_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (state : State) (correct : Correct p initial cubic state) :
    normalizeFieldArray p (load csharp p initial cubic state).value=(load csharp p initial cubic state).value := by
  cases memo : state.cubic with
  | some value => simpa only [load,memo] using (correct.2 value memo).1
  | none => simpa only [load,memo] using SchoofReductionDispatchWork.result_canonical csharp p (Fact.out : Nat.Prime p).pos initial cubic state.cache.values state.cache.positive

theorem load_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (state : State) (correct : Correct p initial cubic state) :
    denote p (load csharp p initial cubic state).value=denote p cubic %ₘ denote p (initial++[1]) := by
  cases memo : state.cubic with
  | some value => simpa only [load,memo] using (correct.2 value memo).2
  | none =>
      simpa only [load,memo] using
        SchoofReductionDispatchWork.result_correct csharp p initial cubic state.cache.values state.cache.positive initialValid correct.1

theorem load_reciprocal (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (state : State) (correct : Reciprocal p initial state.cache) :
    Reciprocal p initial (load csharp p initial cubic state).state.cache := by
  cases memo : state.cubic with
  | some value => simpa only [load,memo] using correct
  | none =>
      simpa only [load,memo,Reciprocal] using
        SchoofReductionDispatchWork.cache_reciprocal csharp p initial cubic state.cache.values state.cache.positive correct

theorem load_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (load csharp p initial cubic state).state := by
  refine ⟨load_reciprocal csharp p initial cubic state correct.1,?_⟩
  intro value equality
  have ready := load_ready csharp p initial cubic state
  have same := Option.some.inj (ready.symm.trans equality)
  rw [← same]
  exact ⟨load_canonical csharp p initial cubic state correct,load_polynomial csharp p initial cubic initialValid state correct⟩

def manual (p : Nat) (initial cubic : List Int) : List Int :=
  SchoofReductionWrapperWork.result p true initial cubic

theorem load_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (state : State) (correct : Correct p initial cubic state) :
    (load csharp p initial cubic state).value=manual p initial cubic := by
  have actual := load_polynomial csharp p initial cubic initialValid state correct
  have reference := SchoofReductionDispatchWork.schoolbook_correct true p initial cubic initialValid
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ (actual.trans reference.symm)
  simpa only [manual,load_canonical csharp p initial cubic state correct,
    SchoofReductionWrapperWork.result_canonical p (Fact.out : Nat.Prime p).pos] using same

def missBudget (height degree width : Nat) : Nat :=
  SchoofReductionDispatchWork.budget height height width degree (2*width)+width+3

def potential (height degree width : Nat) (state : State) : Nat :=
  if state.cubic.isSome then 0 else missBudget height degree width

theorem load_cost_bound (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0<width) (cubicBound : Bounded height width cubic)
    (state : State) (valid : BoundedState p height width state) :
    (load csharp p initial cubic state).cost ≤ if state.cubic.isSome then 2 else missBudget height initial.length width := by
  cases memo : state.cubic with
  | some value => simp only [load,memo,Option.isSome_some,↓reduceIte,le_refl]
  | none =>
      have native := SchoofReductionDispatchWork.cost_bound csharp p height height (2*width) oneLt within initial cubic
        state.cache.values state.cache.positive initialValid valid.1.1 (by omega) (by have := cubicBound.1; omega) valid.1.2 cubicBound.2
      have scaled := dispatch_budget_count_monotone height height initial.length (2*width) cubic.length width cubicBound.1
      simp only [load,memo,Option.isSome_none,Bool.false_eq_true,↓reduceIte]
      unfold missBudget
      have length := cubicBound.1
      omega

theorem load_potential (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0<width) (cubicBound : Bounded height width cubic)
    (state : State) (valid : BoundedState p height width state) :
    (load csharp p initial cubic state).cost+potential height initial.length width (load csharp p initial cubic state).state ≤
      2+potential height initial.length width state := by
  have actual := load_cost_bound csharp p height width oneLt within initial cubic initialValid degreeBound widthPositive cubicBound state valid
  have ready := load_ready csharp p initial cubic state
  have consumed : potential height initial.length width (load csharp p initial cubic state).state=0 := by
    simp only [potential,ready,Option.isSome_some,↓reduceIte]
  rw [consumed,Nat.add_zero]
  unfold potential
  cases memo : state.cubic <;> simp only [memo,Option.isSome_none,Option.isSome_some,Bool.false_eq_true,↓reduceIte] at actual ⊢ <;> omega

theorem multiply_potential (csharp : Bool) (p height degree width : Nat) (initial left right : List Int) (state : State) :
    potential height degree width (multiply csharp p initial left right state).state=potential height degree width state := rfl

theorem add_potential (csharp : Bool) (p height degree width : Nat) (initial left right : List Int) (state : State) :
    potential height degree width (add csharp p initial left right state).state=potential height degree width state := rfl

end Cryptopals.SchoofCubicCacheWork
