import Mathlib.Algebra.Order.BigOperators.Group.List
import Mathlib.Data.List.Perm.Subperm
import Mathlib.Data.List.Range
import Mathlib.Algebra.Order.Ring.Nat

set_option autoImplicit false
set_option Elab.async false

/-! Charge unique in-bounds selected indices against the original list
once, even when execution sorts them or stops early. Weights need not be
distinct. No repeated charge of the entire selected work sum is used. -/
namespace Cryptopals.SEAControllerWeightedIndices

def atCost (costs : List Nat) (index : Nat) : Nat := (costs[index]?).getD 0

def atWeight {α : Type*} (source : List α) (weight : α → Nat) (index : Nat) : Nat :=
  atCost (source.map weight) index

theorem range_sum (costs : List Nat) :
    ((List.range costs.length).map (atCost costs)).sum = costs.sum := by
  induction costs with
  | nil => rfl
  | cons head rest ih =>
      rw [List.length_cons, List.sum_range_succ']
      change head+((List.range rest.length).map (atCost rest)).sum = head+rest.sum
      exact congrArg (fun value => head+value) ih

theorem unique_sum (costs : List Nat) (indices : List Nat) (unique : indices.Nodup)
    (valid : ∀ index ∈ indices, index < costs.length) :
    (indices.map (atCost costs)).sum ≤ costs.sum := by
  have subset : indices ⊆ List.range costs.length := fun index member => List.mem_range.mpr (valid index member)
  obtain ⟨middle, permutation, sublist⟩ := unique.subperm subset
  have same := (permutation.map (atCost costs)).sum_eq
  have bounded := (sublist.map (atCost costs)).sum_le_sum (fun _ _ => Nat.zero_le _)
  exact same.symm.trans_le (bounded.trans_eq (range_sum costs))

theorem selected_sum {α : Type*} (source : List α) (weight : α → Nat) (indices : List Nat)
    (unique : indices.Nodup) (valid : ∀ index ∈ indices, index < source.length) :
    (indices.map (atWeight source weight)).sum ≤ (source.map weight).sum :=
  unique_sum (source.map weight) indices unique (fun index member => by simpa only [List.length_map] using valid index member)

theorem at_found {α : Type*} (source : List α) (weight : α → Nat) (index : Nat) (value : α)
    (found : source[index]? = some value) : atWeight source weight index = weight value := by
  simp only [atWeight, atCost, List.getElem?_map, found, Option.map_some, Option.getD_some]

end Cryptopals.SEAControllerWeightedIndices
