import SchoofReferencePowerWork

set_option autoImplicit false

/-! Both native modular-add policies: Python reduces a raw padded sum;
C# first normalizes it. Arbitrary signed inputs are covered, with a
derived one-bit growth before modulo and actual retained cache state. -/
namespace Cryptopals.SchoofModularSumWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofModularProductWork SchoofSchoolbookWork SchoofPolynomialArithmeticWork

theorem signed_sum_bits (height : Nat) (left right : Int) (hl : left.natAbs.size ≤ height) (hr : right.natAbs.size ≤ height) :
    (left+right).natAbs.size ≤ height+1 := by
  have absolute := Int.natAbs_add_le left right
  have l := Nat.size_le.mp hl
  have r := Nat.size_le.mp hr
  apply Nat.size_le.mpr
  rw [pow_succ]
  omega

theorem raw_bits (height : Nat) (left right : List Int)
    (hl : ∀ value ∈ left, value.natAbs.size ≤ height) (hr : ∀ value ∈ right, value.natAbs.size ≤ height) :
    ∀ value ∈ addCoefficientLists left right, value.natAbs.size ≤ height+1 := by
  induction left generalizing right with
  | nil =>
      intro value member
      exact (hr value member).trans (Nat.le_add_right _ _)
  | cons head rest ih =>
      cases right with
      | nil =>
          intro value member
          exact (hl value member).trans (Nat.le_add_right _ _)
      | cons other tail =>
          intro value member
          change value ∈ (head+other)::addCoefficientLists rest tail at member
          rcases List.mem_cons.mp member with same | later
          · subst value
            exact signed_sum_bits height head other (hl head List.mem_cons_self) (hr other List.mem_cons_self)
          · exact ih tail (fun next member => hl next (List.mem_cons_of_mem head member))
              (fun next member => hr next (List.mem_cons_of_mem other member)) value later

theorem cast_raw (p : Nat) (left right : List Int) :
    castCoefficients p (addCoefficientLists left right)=addCoefficientLists (castCoefficients p left) (castCoefficients p right) := by
  induction left generalizing right with
  | nil => simp only [addCoefficientLists,castCoefficients]
  | cons head rest ih =>
      cases right with
      | nil => simp only [addCoefficientLists,castCoefficients]
      | cons other tail =>
          simp only [addCoefficientLists,castCoefficients,Int.cast_add]
          exact congrArg (List.cons _) (ih tail)

theorem raw_polynomial (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    denote p (addCoefficientLists left right)=denote p left+denote p right := by
  unfold denote
  rw [cast_raw,fromCoefficients_addCoefficientLists]

def input (csharp : Bool) (p : Nat) (left right : List Int) : List Int :=
  if csharp then normalizeFieldArray p (addCoefficientLists left right) else addCoefficientLists left right

theorem input_length (csharp : Bool) (p : Nat) (left right : List Int) :
    (input csharp p left right).length ≤ max left.length right.length := by
  cases csharp
  · exact (raw_add_length left right).le
  · exact (normalizeFieldArray_length_le p _).trans_eq (raw_add_length left right)

theorem input_bits (csharp : Bool) (p height width : Nat) (positive : 0<p) (within : p<2^height)
    (left right : List Int) (hl : Bounded height width left) (hr : Bounded height width right) :
    ∀ value ∈ input csharp p left right, value.natAbs.size ≤ height+1 := by
  cases csharp
  · exact raw_bits height left right hl.2 hr.2
  · intro value member
    have valid := normalized_canonical p positive (addCoefficientLists left right) value member
    exact (Nat.size_le.mpr ((cell_nat_abs p value valid).trans within)).trans (Nat.le_add_right _ _)

theorem input_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    denote p (input csharp p left right)=denote p left+denote p right := by
  cases csharp
  · exact raw_polynomial p left right
  · change denote p (normalizeFieldArray p (addCoefficientLists left right))=_
    rw [show denote p (normalizeFieldArray p (addCoefficientLists left right))=denote p (addCoefficientLists left right) from normalizeFieldArray_polynomial p _,
      raw_polynomial]

def rawCost (left right : List Int) : Nat :=
  ((List.range (max left.length right.length)).map (fun index => charge (cell left index) (cell right index)+5)).sum+1

theorem raw_cost_bound (height width : Nat) (left right : List Int) (hl : Bounded height width left) (hr : Bounded height width right) :
    rawCost left right ≤ width*((2*height+1)^2+5)+1 := by
  have cells := SchoofSubtractionRowWork.sum_map_bound (List.range (max left.length right.length))
    (fun index => charge (cell left index) (cell right index)+5) ((2*height+1)^2+5) (by
      intro index _
      have charged := SchoofSubtractionRowWork.charge_of_sizes _ _ height height
        (SchoofNewtonStepWork.cell_bits left height index hl.2) (SchoofNewtonStepWork.cell_bits right height index hr.2)
      have same : height+height+1=2*height+1 := by omega
      rw [same] at charged
      omega)
  have length : max left.length right.length ≤ width := by have := hl.1; have := hr.1; omega
  have scaled := Nat.mul_le_mul_right ((2*height+1)^2+5) length
  simp only [List.length_range] at cells
  unfold rawCost
  omega

def preparationCost (csharp : Bool) (p : Nat) (left right : List Int) : Nat :=
  rawCost left right+(if csharp then normalizationCost p (addCoefficientLists left right)+
    (SchoofTrimWork.run (reduceIntegerCoefficients p (addCoefficientLists left right))).checks else 0)

def preparationBudget (height width : Nat) : Nat := width*((2*height+1)^2+(2*height+2)^2+8)+3

theorem preparation_cost_bound (csharp : Bool) (p height width : Nat) (within : p<2^height)
    (left right : List Int) (hl : Bounded height width left) (hr : Bounded height width right) :
    preparationCost csharp p left right ≤ preparationBudget height width := by
  have raw := raw_cost_bound height width left right hl hr
  have normalization := SchoofDivisionWrapperWork.normalization_pointwise p height (height+1) within
    (addCoefficientLists left right) (raw_bits height left right hl.2 hr.2)
  have trim := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p (addCoefficientLists left right))
  have length : (addCoefficientLists left right).length ≤ width := by
    rw [raw_add_length]; have := hl.1; have := hr.1; omega
  have mappedLength : (reduceIntegerCoefficients p (addCoefficientLists left right)).length=(addCoefficientLists left right).length := by
    simp only [reduceIntegerCoefficients,List.length_map]
  rw [mappedLength] at trim
  have normScale := Nat.mul_le_mul_right (((height+1)+height+1)^2+2) length
  have optional : (if csharp then normalizationCost p (addCoefficientLists left right)+
      (SchoofTrimWork.run (reduceIntegerCoefficients p (addCoefficientLists left right))).checks else 0) ≤
      width*((2*height+2)^2+3)+2 := by
    have same : height+1+height+1=2*height+2 := by omega
    rw [same] at normalization normScale
    cases csharp
    · exact Nat.zero_le _
    · change normalizationCost p (addCoefficientLists left right)+
        (SchoofTrimWork.run (reduceIntegerCoefficients p (addCoefficientLists left right))).checks ≤ _
      simp only [Nat.mul_add] at normalization normScale ⊢
      omega
  unfold preparationCost preparationBudget
  simp only [Nat.mul_add] at raw optional ⊢
  omega

def step (csharp : Bool) (p : Nat) (initial left right : List Int) (cache : Cache) :
    SchoofBinaryPowerWork.Step (List Int) Cache :=
  let values := input csharp p left right
  let reduced := SchoofReductionDispatchWork.execute csharp p initial values cache.values cache.positive
  ⟨reduced.values,
    ⟨reduced.cache,SchoofReductionDispatchWork.cache_positive csharp p initial values cache.values cache.positive⟩,
    preparationCost csharp p left right+
      SchoofReductionDispatchWork.cost csharp p initial values cache.values cache.positive+2⟩

theorem value_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (initial left right : List Int) (cache : Cache) :
    normalizeFieldArray p (step csharp p initial left right cache).value=(step csharp p initial left right cache).value :=
  SchoofReductionDispatchWork.result_canonical csharp p positive initial _ cache.values cache.positive

theorem value_bounded (csharp : Bool) (p height width : Nat) (positive : 0<p) (within : p<2^height)
    (initial left right : List Int) (degreeBound : initial.length ≤ width) (cache : Cache) :
    Bounded height width (step csharp p initial left right cache).value :=
  canonical_bounded p height width within _
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (value_canonical csharp p positive initial left right cache))
    ((SchoofModularProductWork.reducer_length csharp p initial _ cache.values cache.positive).trans degreeBound)

theorem state_bounded (csharp : Bool) (p height width : Nat) (positive : 0<p) (initial left right : List Int) (cache : Cache)
    (hl : Bounded height width left) (hr : Bounded height width right) (valid : StateBound p width cache) :
    StateBound p width (step csharp p initial left right cache).state := by
  have inputLength : (input csharp p left right).length ≤ 2*width := by
    have input := input_length csharp p left right
    have := hl.1
    have := hr.1
    omega
  exact ⟨SchoofReductionDispatchWork.cache_canonical csharp p positive initial _ cache.values cache.positive valid.1,
    SchoofModularProductWork.reducer_cache_limit csharp p (2*width) initial _ cache.values cache.positive inputLength valid.2⟩

theorem state_reciprocal (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial left right : List Int)
    (cache : Cache) (correct : Reciprocal p initial cache) :
    Reciprocal p initial (step csharp p initial left right cache).state :=
  SchoofReductionDispatchWork.cache_reciprocal csharp p initial _ cache.values cache.positive correct

theorem value_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial left right : List Int)
    (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    denote p (step csharp p initial left right cache).value=(denote p left+denote p right)%ₘdenote p (initial++[1]) := by
  have actual := SchoofReductionDispatchWork.result_correct csharp p initial
    (input csharp p left right) cache.values cache.positive valid correct
  rw [input_polynomial] at actual
  exact actual

def budget (height degree width : Nat) : Nat :=
  preparationBudget height width+SchoofReductionDispatchWork.budget height (height+1) width degree (2*width)+2

theorem cost_bound (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial left right : List Int) (cache : Cache) (validInitial : Canonical p initial)
    (degreeBound : initial.length ≤ width) (widthPositive : 0<width)
    (hl : Bounded height width left) (hr : Bounded height width right) (valid : StateBound p width cache) :
    (step csharp p initial left right cache).cost ≤ budget height initial.length width := by
  let values := input csharp p left right
  have length : values.length ≤ width := by
    have bound := input_length csharp p left right
    have := hl.1
    have := hr.1
    dsimp only [values]
    omega
  have prep := preparation_cost_bound csharp p height width within left right hl hr
  have reduction := SchoofReductionDispatchWork.cost_bound csharp p height (height+1) (2*width) oneLt within
    initial values cache.values cache.positive validInitial valid.1 (by omega) (by omega) valid.2
    (input_bits csharp p height width (by omega) within left right hl hr)
  have count := dispatch_budget_count_monotone height (height+1) initial.length (2*width) values.length width length
  change preparationCost csharp p left right+
    SchoofReductionDispatchWork.cost csharp p initial values cache.values cache.positive+2 ≤ _
  unfold budget
  omega

theorem step_closed (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial : List Int) (validInitial : Canonical p initial) (degreeBound : initial.length ≤ width) (widthPositive : 0<width)
    (left right : List Int) (cache : Cache) (hl : Bounded height width left) (hr : Bounded height width right)
    (valid : StateBound p width cache) :
    Bounded height width (step csharp p initial left right cache).value ∧
      StateBound p width (step csharp p initial left right cache).state ∧
      (step csharp p initial left right cache).cost ≤ budget height initial.length width :=
  ⟨value_bounded csharp p height width (by omega) within initial left right degreeBound cache,
    state_bounded csharp p height width (by omega) initial left right cache hl hr valid,
    cost_bound csharp p height width oneLt within initial left right cache validInitial degreeBound widthPositive hl hr valid⟩


theorem value_length (csharp : Bool) (p : Nat) (initial left right : List Int) (cache : Cache) :
    (step csharp p initial left right cache).value.length ≤ initial.length :=
  SchoofModularProductWork.reducer_length csharp p initial _ cache.values cache.positive

def manual (p : Nat) (initial left right : List Int) : List Int :=
  SchoofReductionWrapperWork.result p true initial (addCoefficientLists left right)

theorem value_eq_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial left right : List Int)
    (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    (step csharp p initial left right cache).value=manual p initial left right := by
  have actual := value_polynomial csharp p initial left right cache valid correct
  have reference := SchoofReductionDispatchWork.schoolbook_correct true p initial (addCoefficientLists left right) valid
  rw [raw_polynomial] at reference
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ (actual.trans reference.symm)
  simpa only [manual,value_canonical csharp p (Fact.out : Nat.Prime p).pos,
    SchoofReductionWrapperWork.result_canonical p (Fact.out : Nat.Prime p).pos] using same

end Cryptopals.SchoofModularSumWork
