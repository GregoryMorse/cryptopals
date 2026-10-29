import SEAFieldScalarWork

set_option autoImplicit false

/-! A manual two-element ordering/deduplication route. Both input values
are already evaluated; equal values produce one result, and unequal values
produce both in increasing order. No sorting-library correctness is used. -/
namespace Cryptopals.SEAOrderedPairWork

open SchoofCrtStepWork

def ordered (left right : Int) : List Int :=
  if left=right then [left] else if left<right then [left,right] else [right,left]

theorem mem_ordered (value left right : Int) : value ∈ ordered left right ↔ value=left ∨ value=right := by
  unfold ordered
  split_ifs <;> simp_all [or_comm]

theorem length_exact (left right : Int) : (ordered left right).length=if left=right then 1 else 2 := by
  unfold ordered
  split_ifs <;> rfl

theorem nonempty (left right : Int) : ordered left right ≠ [] := by
  unfold ordered
  split_ifs <;> simp

theorem strictly_ordered (left right : Int) : (ordered left right).Pairwise (·<·) := by
  unfold ordered
  split_ifs with equal smaller
  · simp
  · simpa using smaller
  · have backwards : right < left := by omega
    simpa using backwards

theorem no_duplicates (left right : Int) : (ordered left right).Nodup := by
  unfold ordered
  split_ifs <;> simp_all [eq_comm]

theorem head_minimum (left right : Int) : (ordered left right).head?=some (min left right) := by
  unfold ordered
  split_ifs with equal smaller
  · simp only [List.head?_cons,min_eq_left (by omega : left ≤ right)]
  · simp only [List.head?_cons,min_eq_left smaller.le]
  · simp only [List.head?_cons,min_eq_right (by omega : right ≤ left)]

theorem last_maximum (left right : Int) : (ordered left right).getLast?=some (max left right) := by
  unfold ordered
  split_ifs with equal smaller
  · simp only [List.getLast?_singleton,max_eq_left (by omega : right ≤ left)]
  · simp only [List.getLast?_cons_cons,List.getLast?_singleton,max_eq_right smaller.le]
  · simp only [List.getLast?_cons_cons,List.getLast?_singleton,max_eq_left (by omega : right ≤ left)]

theorem result_heights (left right : Int) (leftBits rightBits : Nat)
    (hl : left.natAbs.size ≤ leftBits) (hr : right.natAbs.size ≤ rightBits) :
    ∀ value ∈ ordered left right, value.natAbs.size ≤ max leftBits rightBits := by
  intro value member
  rcases (mem_ordered value left right).mp member with same | same
  · subst value; exact hl.trans (Nat.le_max_left _ _)
  · subst value; exact hr.trans (Nat.le_max_right _ _)

def cost (left right : Int) : Nat :=
  charge left right+(if left=right then 0 else charge left right)+5

def budget (leftBits rightBits : Nat) : Nat := 2*(leftBits+rightBits+1)^2+5

theorem complete_cost (left right : Int) (leftBits rightBits : Nat)
    (hl : left.natAbs.size ≤ leftBits) (hr : right.natAbs.size ≤ rightBits) :
    cost left right ≤ budget leftBits rightBits := by
  have comparison := SchoofSubtractionRowWork.charge_of_sizes left right leftBits rightBits hl hr
  change charge left right ≤ (leftBits+rightBits+1)^2 at comparison
  unfold cost budget
  split <;> omega

theorem evaluation_retained (left right : Int) (before : Nat) :
    before ≤ before+cost left right := by omega

end Cryptopals.SEAOrderedPairWork
