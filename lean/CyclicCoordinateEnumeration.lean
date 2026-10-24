import BoundedSearchBudget
import TwistFiniteCoordinateSearch

set_option autoImplicit false

/-! A finite cyclic scan visits each canonical field coordinate exactly once,
from any starting offset. The predicate is arbitrary: this is enumeration
and integer arithmetic, independent of its eventual application. -/
namespace Cryptopals.CyclicCoordinateEnumeration

def offsetFor (field start target : Nat) : Nat :=
  if target < start % field then target + field - start % field else target - start % field

theorem offset_within_and_hits (field start target : Nat) (positive : 0 < field)
    (within : target < field) :
    offsetFor field start target < field ∧
      (start + offsetFor field start target) % field = target := by
  have reduced := Nat.mod_lt start positive
  by_cases wrapped : target < start % field
  · have sum : start % field + (target + field - start % field) = target + field := by omega
    refine ⟨by simp only [offsetFor, ite_eq_left wrapped]; omega, ?_⟩
    rw [offsetFor, ite_eq_left wrapped, ← Nat.mod_add_mod, sum]
    simp only [Nat.add_mod_right, Nat.mod_eq_of_lt within]
  · have sum : start % field + (target - start % field) = target := by omega
    refine ⟨by simp only [offsetFor, ite_eq_right wrapped]; omega, ?_⟩
    rw [offsetFor, ite_eq_right wrapped, ← Nat.mod_add_mod, sum, Nat.mod_eq_of_lt within]

theorem coordinate_scan_injective (field start left right : Nat)
    (leftWithin : left < field) (rightWithin : right < field)
    (same : (start + left) % field = (start + right) % field) : left = right := by
  have reduced : left ≡ right [MOD field] := Nat.ModEq.add_left_cancel' start same
  simpa only [Nat.ModEq, Nat.mod_eq_of_lt leftWithin, Nat.mod_eq_of_lt rightWithin] using reduced

theorem coordinate_image_eq_range (field start : Nat) (positive : 0 < field) :
    (Finset.range field).image (fun offset => (start + offset) % field) = Finset.range field := by
  ext target
  constructor
  · rintro member
    obtain ⟨offset, _, rfl⟩ := Finset.mem_image.mp member
    exact Finset.mem_range.mpr (Nat.mod_lt _ positive)
  · intro member
    have witness := offset_within_and_hits field start target positive (Finset.mem_range.mp member)
    exact Finset.mem_image.mpr ⟨offsetFor field start target, Finset.mem_range.mpr witness.1, witness.2⟩

theorem coordinate_image_card (field start : Nat) (positive : 0 < field) :
    ((Finset.range field).image (fun offset => (start + offset) % field)).card = field := by
  rw [coordinate_image_eq_range field start positive, Finset.card_range]

def countedScan (field start : Nat) (accept : Nat → Bool) : Option Nat × Nat :=
  BoundedSearchBudget.firstSomeCount
    (fun offset => if accept ((start + offset) % field) then some ((start + offset) % field) else none)
    (List.range field)

theorem counted_scan_result (field start : Nat) (accept : Nat → Bool) :
    (countedScan field start accept).1 = TwistFiniteCoordinateSearch.scan field start accept := by
  have mappedFind (values : List Nat) :
      values.findSome? (fun offset =>
        if accept ((start + offset) % field) then some ((start + offset) % field) else none) =
      (values.map (fun offset => (start + offset) % field)).find? accept := by
    induction values with
    | nil => rfl
    | cons offset rest ih =>
        cases accepted : accept ((start + offset) % field) <;>
          simp [List.findSome?, accepted, ih]
  exact (BoundedSearchBudget.first_some_result _ _).trans (mappedFind _)

theorem counted_scan_cost_le (field start : Nat) (accept : Nat → Bool) :
    (countedScan field start accept).2 ≤ field := by
  exact (BoundedSearchBudget.first_some_count_le _ _).trans_eq (by simp)

theorem scan_complete (field start target : Nat) (accept : Nat → Bool)
    (positive : 0 < field) (within : target < field) (accepted : accept target = true) :
    (countedScan field start accept).1 ≠ none := by
  have witness := offset_within_and_hits field start target positive within
  have succeeds := TwistFiniteCoordinateSearch.scan_isSome_of_witness field start
    (offsetFor field start target) accept witness.1 (by rw [witness.2]; exact accepted)
  rw [← counted_scan_result] at succeeds
  intro absent
  simp [absent] at succeeds

theorem scan_none_iff (field start : Nat) (accept : Nat → Bool) (positive : 0 < field) :
    (countedScan field start accept).1 = none ↔ ∀ target < field, accept target = false := by
  constructor
  · intro absent target within
    cases accepted : accept target with
    | false => rfl
    | true => exact False.elim (scan_complete field start target accept positive within accepted absent)
  · intro rejected
    rw [counted_scan_result]
    apply List.find?_eq_none.mpr
    intro value member
    obtain ⟨offset, _, rfl⟩ := List.mem_map.mp member
    simp [rejected _ (Nat.mod_lt _ positive)]

theorem failed_scan_cost_exact (field start : Nat) (accept : Nat → Bool)
    (absent : (countedScan field start accept).1 = none) :
    (countedScan field start accept).2 = field := by
  exact (BoundedSearchBudget.failed_scan_counts_all _ _ absent).trans (by simp)

end Cryptopals.CyclicCoordinateEnumeration
