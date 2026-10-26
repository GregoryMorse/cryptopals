import SchoofNormInverseWork
import SchoofPairLinearWork

set_option autoImplicit false

/-! A manual unit-cache reference, with full pair equality envelopes.
The efficient native hash tables remain reference alternatives. -/
namespace Cryptopals.SchoofUnitCacheLookupWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofPairLinearWork
open SchoofPolynomialInverseWork
abbrev Value := SchoofPairProductWork.Value

def GoodValue (p height width : Nat) (value : Value) : Prop :=
  Normalized p value ∧ SchoofPairProductWork.BoundedValue height width value

def equalityCost (left right : Value) : Nat :=
  comparisonCost left.1 right.1+comparisonCost left.2 right.2+4

def equalityBudget (height width : Nat) : Nat := 2*comparisonBudget height width+4

theorem equality_cost_bound (p height width : Nat) (positive : 0 < p) (within : p < 2^height)
    (left right : Value) (hl : GoodValue p height width left) (hr : GoodValue p height width right) :
    equalityCost left right ≤ equalityBudget height width := by
  have first := comparison_cost_bound p height width within left.1 right.1
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ hl.1.1)
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ hr.1.1) hl.2.1.1 hr.2.1.1
  have second := comparison_cost_bound p height width within left.2 right.2
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ hl.1.2)
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ hr.1.2) hl.2.2.1 hr.2.2.1
  unfold equalityCost equalityBudget
  omega

structure Search where
  hit : Bool
  cost : Nat

def search (value : Value) : List Value → Search
  | [] => ⟨false,1⟩
  | first::rest =>
      if value=first then ⟨true,equalityCost value first+1⟩
      else let later := search value rest
           ⟨later.hit,equalityCost value first+1+later.cost⟩

theorem search_hit_iff (value : Value) (entries : List Value) :
    (search value entries).hit=true ↔ value ∈ entries := by
  induction entries with
  | nil => simp [search]
  | cons first rest ih =>
      by_cases hit : value=first
      · simp [search,hit]
      · simp [search,hit,ih]

theorem search_miss_iff (value : Value) (entries : List Value) :
    (search value entries).hit=false ↔ value ∉ entries := by
  have law := search_hit_iff value entries
  cases found : (search value entries).hit <;> simp_all

def searchBudget (height width count : Nat) : Nat := count*(equalityBudget height width+1)+1

theorem search_cost_bound (p height width : Nat) (positive : 0 < p) (within : p < 2^height)
    (value : Value) (good : GoodValue p height width value)
    (entries : List Value) (valid : ∀ entry ∈ entries, GoodValue p height width entry) :
    (search value entries).cost ≤ searchBudget height width entries.length := by
  induction entries with
  | nil => simp only [search,searchBudget,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons first rest ih =>
      have head := equality_cost_bound p height width positive within value first good (valid first (by simp))
      have tail := ih (fun entry member => valid entry (by simp only [List.mem_cons]; exact Or.inr member))
      by_cases hit : value=first
      · simp only [search,ite_eq_left hit,searchBudget,List.length_cons,Nat.add_mul,Nat.one_mul]
        unfold searchBudget at tail
        omega
      · simp only [search,ite_eq_right hit,searchBudget,List.length_cons,Nat.add_mul,Nat.one_mul]
        unfold searchBudget at tail
        omega

def copyCost (value : Value) : Nat := value.1.length+value.2.length+4

theorem copy_cost_bound (height width : Nat) (value : Value)
    (bounded : SchoofPairProductWork.BoundedValue height width value) :
    copyCost value ≤ 2*width+4 := by
  have a := bounded.1.1
  have b := bounded.2.1
  unfold copyCost
  omega

theorem zero_good (p height width : Nat) : GoodValue p height width ([],[]) := by
  exact ⟨⟨rfl,rfl⟩,⟨⟨by simp,by simp⟩,⟨by simp,by simp⟩⟩⟩

theorem zero_cost_bound (p height width : Nat) (positive : 0 < p) (within : p < 2^height)
    (value : Value) (good : GoodValue p height width value) :
    equalityCost value ([],[]) ≤ equalityBudget height width :=
  equality_cost_bound p height width positive within value ([],[]) good (zero_good p height width)

end Cryptopals.SchoofUnitCacheLookupWork
