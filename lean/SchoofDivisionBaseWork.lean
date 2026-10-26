import SchoofDivisionBaseExpressions
import SchoofDivisionPrimitiveWork
import SchoofDivisionMemoBounds

set_option autoImplicit false

/-! Actual base coefficients and the eager division-free preparation block.
Both normalized products and all raw base expressions are charged. -/
namespace Cryptopals.SchoofDivisionBaseWork

open SchoofTorsionRing SchoofIntBridge SchoofSignedProductWork
open SchoofCanonicalCoefficients SchoofDivisionBaseExpressions
open SchoofDivisionPrimitiveWork

def coefficients (free : Bool) (p : Nat) (a b : Int) (n : Nat) : List Int :=
  if free then SchoofDivisionFree.base p a b n
  else (SchoofDivisionSource.base p a b n).coefficient

def cost (csharp free : Bool) (p : Nat) (a b : Int) (n : Nat) : Nat :=
  if n=3 then SchoofDivisionBaseExpressions.cost (operationsThree a b) 15+
    normalizeCost p (rawThree a b)+6
  else if n=4 then
    SchoofDivisionBaseExpressions.cost (operationsFour a b) 30+
      normalizeCost p (rawFour a b)+
      multiplyCost csharp p [if free then 2 else 4] (normalizeFieldArray p (rawFour a b))+6
  else 6

def budget (height : Nat) : Nat :=
  max (4*(6*height+15)^2+15+normalizeBudget (bits height) height 5)
    (11*(6*height+15)^2+30+normalizeBudget (bits height) height 7+multiplyBudget height 7)+6

theorem three_literal (free : Bool) (p : Nat) (a b : Int) :
    coefficients free p a b 3=normalizeFieldArray p (rawThree a b) := by
  cases free <;> rfl

theorem four_literal (free : Bool) (p : Nat) (a b : Int) :
    coefficients free p a b 4=multiplyIntegerLoopsSkip p [if free then 2 else 4]
      (normalizeFieldArray p (rawFour a b)) := by
  cases free <;> rfl

theorem scalar_bits (p height : Nat) (large : 3 < p) (within : p < 2^height) :
    (4:Int).natAbs.size ≤ height ∧ (2:Int).natAbs.size ≤ height ∧ (1:Int).natAbs.size ≤ height := by
  have four : (4:Nat).size ≤ height := Nat.size_le.mpr (by omega)
  have cfour : (4:Nat).size=3 := by decide
  have ctwo : (2:Int).natAbs.size=2 := by decide
  have cone : (1:Int).natAbs.size=1 := by decide
  have cfourInt : (4:Int).natAbs.size=3 := by decide
  omega

theorem core_bounded (p height : Nat) (positive : 0 < p) (within : p < 2^height) (a b : Int) :
    Bounded height 7 (normalizeFieldArray p (rawFour a b)) :=
  normalized_bounded p height 7 positive within _ (by simp [rawFour])

theorem base_bounded (free : Bool) (p height : Nat) (large : 3 < p) (within : p < 2^height)
    (a b : Int) (n : Nat) :
    Bounded height 7 (coefficients free p a b n) := by
  have constants := scalar_bits p height large within
  have oneBound : Bounded height 7 [1] := ⟨by simp,by
    intro value member
    have same := List.mem_singleton.mp member
    rw [same]
    exact constants.2.2⟩
  have twoBound : Bounded height 7 [2] := ⟨by simp,by
    intro value member
    have same := List.mem_singleton.mp member
    rw [same]
    exact constants.2.1⟩
  have emptyBound : Bounded height 7 ([] : List Int) := ⟨by simp,by simp⟩
  have threeBound := normalized_bounded p height 7 (by omega) within (rawThree a b)
    (by simp [rawThree])
  have fourBound := scalar_product_bounded p height 7 (by omega) within
    (if free then 2 else 4) _ (core_bounded p height (by omega) within a b).1
  cases n with
  | zero => cases free <;> exact emptyBound
  | succ n => cases n with
    | zero => cases free <;> exact oneBound
    | succ n => cases n with
      | zero => cases free
                · exact twoBound
                · exact oneBound
      | succ n => cases n with
        | zero => rw [three_literal]; exact threeBound
        | succ n => cases n with
          | zero => rw [four_literal]; exact fourBound
          | succ n => cases free <;> exact emptyBound

theorem base_canonical (free : Bool) (p : Nat) (large : 3 < p) (a b : Int) (n : Nat)
    (small : n ≤ 4) :
    normalizeFieldArray p (coefficients free p a b n)=coefficients free p a b n := by
  cases free
  · exact SchoofDivisionCanonical.base_canonical p large a b n
  · exact SchoofDivisionMemoBounds.free_base_canonical p large a b n small

theorem cost_bound (csharp free : Bool) (p height : Nat) (large : 3 < p)
    (within : p < 2^height) (a b : Int)
    (ha : a.natAbs.size ≤ height) (hb : b.natAbs.size ≤ height) (n : Nat) :
    cost csharp free p a b n ≤ budget height := by
  by_cases three : n=3
  · rw [cost,ite_eq_left three]
    have raw := three_cost_bound a b height ha hb
    have normalized := normalize_cost_bound p (bits height) height 5 within (rawThree a b)
      ⟨by simp [rawThree],three_raw_bounds a b height ha hb⟩
    exact Nat.add_le_add_right
      ((Nat.add_le_add raw normalized).trans (Nat.le_max_left _ _)) 6
  · by_cases four : n=4
    · rw [cost,ite_eq_right three,ite_eq_left four]
      have raw := four_cost_bound a b height ha hb
      have normalized := normalize_cost_bound p (bits height) height 7 within (rawFour a b)
        ⟨by simp [rawFour],four_raw_bounds a b height ha hb⟩
      have constants := scalar_bits p height large within
      have small : (if free then (2:Int) else 4).natAbs.size ≤ height := by
        cases free
        · exact constants.1
        · exact constants.2.1
      have scalar : Bounded height 7 [if free then 2 else 4] := by
        refine ⟨by simp,?_⟩
        intro value member
        have same := List.mem_singleton.mp member
        rw [same]
        exact small
      have product := multiply_cost_bound csharp p height 7 within _ _ scalar
        (core_bounded p height (by omega) within a b)
      exact Nat.add_le_add_right
        ((Nat.add_le_add (Nat.add_le_add raw normalized) product).trans (Nat.le_max_right _ _)) 6
    · rw [cost,ite_eq_right three,ite_eq_right four]
      exact Nat.le_add_left _ _

def cubic (p : Nat) (a b : Int) : List Int := normalizeFieldArray p [b,a,0,1]

def squared (p : Nat) (a b : Int) : List Int := multiplyIntegerLoopsSkip p [4] (cubic p a b)

def fourth (p : Nat) (a b : Int) : List Int := multiplyIntegerLoopsSkip p (squared p a b) (squared p a b)

theorem cubic_bounded (p height : Nat) (positive : 0 < p) (within : p < 2^height) (a b : Int) :
    Bounded height 4 (cubic p a b) := normalized_bounded p height 4 positive within _ (by simp)

theorem squared_bounded (p height : Nat) (positive : 0 < p) (within : p < 2^height) (a b : Int) :
    Bounded height 4 (squared p a b) :=
  scalar_product_bounded p height 4 positive within 4 _ (cubic_bounded p height positive within a b).1

theorem fourth_bounded (p height : Nat) (positive : 0 < p) (within : p < 2^height) (a b : Int) :
    Bounded height 7 (fourth p a b) := by
  have square := squared_bounded p height positive within a b
  have canonical := product_canonical p (squared p a b) (squared p a b)
  have length := SchoofPolynomialArrayBounds.product_length p (squared p a b) (squared p a b)
  rw [← multiplyIntegerLoopsSkip_eq] at length
  have size := square.1
  have actualBound : (multiplyIntegerLoopsSkip p (squared p a b) (squared p a b)).length ≤ 7 := by
    split at length <;> omega
  exact canonical_bounded p height 7 within _
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ canonical) actualBound

theorem cubic_literal (p : Nat) (oneLt : 1 < p) (a b : Int) (ha : Cell p a) (hb : Cell p b) :
    cubic p a b=[b,a,0,1] := by
  apply SchoofModulusConstructionWork.monic_array_normalized p oneLt [b,a,0]
  intro value member
  simp only [List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl
  · exact hb
  · exact ha
  · exact ⟨le_refl _,by exact_mod_cast (by omega : 0 < p)⟩

theorem fourth_literal (p : Nat) (oneLt : 1 < p) (a b : Int) (ha : Cell p a) (hb : Cell p b) :
    fourth p a b=SchoofDivisionFree.psi2Fourth p a b := by
  simp only [fourth,squared,cubic_literal p oneLt a b ha hb,SchoofDivisionFree.psi2Fourth]

def preparationCost (csharp : Bool) (p : Nat) (a b : Int) : Nat :=
  normalizeCost p [b,a,0,1]+
    multiplyCost csharp p [4] (cubic p a b)+
    multiplyCost csharp p (squared p a b) (squared p a b)+
    cost csharp true p a b 3+cost csharp true p a b 4+15

def preparationBudget (height : Nat) : Nat :=
  normalizeBudget height height 4+2*multiplyBudget height 7+2*budget height+15

theorem preparation_cost_bound (csharp : Bool) (p height : Nat) (large : 3 < p)
    (within : p < 2^height) (a b : Int)
    (ha : a.natAbs.size ≤ height) (hb : b.natAbs.size ≤ height) :
    preparationCost csharp p a b ≤ preparationBudget height := by
  have constants := scalar_bits p height large within
  have zero : (0:Int).natAbs.size ≤ height := by simp
  have raw : Bounded height 4 [b,a,0,1] := by
    refine ⟨by simp,?_⟩
    intro value member
    simp only [List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl | rfl | rfl | rfl <;> omega
  have scalar : Bounded height 7 [4] := ⟨by simp,by simpa using constants.1⟩
  have norm := normalize_cost_bound p height height 4 within _ raw
  have f := bounded_mono_width height 4 7 _ (cubic_bounded p height (by omega) within a b) (by decide)
  have square := bounded_mono_width height 4 7 _ (squared_bounded p height (by omega) within a b) (by decide)
  have first := multiply_cost_bound csharp p height 7 within _ _ scalar f
  have second := multiply_cost_bound csharp p height 7 within _ _ square square
  have three := cost_bound csharp true p height large within a b ha hb 3
  have four := cost_bound csharp true p height large within a b ha hb 4
  unfold preparationCost preparationBudget
  omega

end Cryptopals.SchoofDivisionBaseWork
