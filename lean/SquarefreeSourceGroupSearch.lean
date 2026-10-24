import BoundedSearchBudget

set_option autoImplicit false

/-! Source-shaped square-free subgroup search: ceiling square-root width,
first-insert table, and the inclusive final giant step. -/
namespace Cryptopals.SquarefreeSourceGroupSearch

def ceilingWidth (order : Nat) : Nat :=
  Nat.sqrt order + if (Nat.sqrt order) ^ 2 < order then 1 else 0

theorem ceiling_width_eq (order : Nat) (positive : 0 < order) :
    ceilingWidth order = Nat.sqrt (order - 1) + 1 := by
  have monotone := Nat.sqrt_le_sqrt (Nat.sub_le order 1)
  have jump : Nat.sqrt order ≤ Nat.sqrt (order - 1) + 1 := by
    have adjacent := Nat.sqrt_succ_le_succ_sqrt (order - 1)
    simpa only [Nat.succ_eq_add_one, Nat.sub_add_cancel positive] using adjacent
  by_cases gap : (Nat.sqrt order) ^ 2 < order
  · have lower : Nat.sqrt order ≤ Nat.sqrt (order - 1) :=
      Nat.le_sqrt'.mpr (by omega)
    have same := Nat.le_antisymm lower monotone
    rw [ceilingWidth, ite_eq_left gap, same]
  · have square : (Nat.sqrt order) ^ 2 = order := by
      have bounded := Nat.sqrt_le' order
      omega
    have strict : Nat.sqrt (order - 1) < Nat.sqrt order :=
      Nat.sqrt_lt'.mpr (by rw [square]; omega)
    simp only [ceilingWidth, ite_eq_right gap, Nat.add_zero]
    omega

theorem ceiling_width_le_order (order : Nat) (positive : 0 < order) :
    ceilingWidth order ≤ order := by
  rw [ceiling_width_eq order positive]
  have bound := Nat.sqrt_le_self (order - 1)
  omega

theorem successful_prefix_stable {α β : Type*} (test : α → Option β)
    (front back : List α) (answer : β)
    (found : (BoundedSearchBudget.firstSomeCount test front).1 = some answer) :
    BoundedSearchBudget.firstSomeCount test (front ++ back) =
      BoundedSearchBudget.firstSomeCount test front := by
  induction front with
  | nil => cases found
  | cons head rest ih =>
      cases accepted : test head with
      | some value => simp only [List.cons_append, BoundedSearchBudget.firstSomeCount, accepted]
      | none =>
          have later : (BoundedSearchBudget.firstSomeCount test rest).1 = some answer := by
            simpa only [BoundedSearchBudget.firstSomeCount, accepted] using found
          simp only [List.cons_append, BoundedSearchBudget.firstSomeCount, accepted, ih later]

variable {G : Type*} [CommGroup G] [DecidableEq G]

def search (base target : G) (order : Nat) : Option Nat × Nat :=
  let width := ceilingWidth order
  let giants := BoundedSearchBudget.firstSomeCount
    (IncrementalBabyTable.tableGiantStep base target (order - 1) width) (List.range (width + 1))
  (giants.1, width + giants.2)

theorem search_sound (base target : G) (order candidate : Nat) (positive : 0 < order)
    (returned : (search base target order).1 = some candidate) :
    candidate < order ∧ base ^ candidate = target := by
  rw [search, BoundedSearchBudget.first_some_result] at returned
  obtain ⟨giant, _, found⟩ := List.exists_of_findSome?_eq_some returned
  rw [IncrementalBabyTable.table_giant_step_eq] at found
  have valid := ExecutableBoundedLog.giant_step_sound _ _ _ _ _ _ found
  exact ⟨by omega, valid.2⟩

theorem search_recovers_with_cost (base target : G) (order exponent : Nat)
    (positive : 0 < order) (exactOrder : orderOf base = order)
    (within : exponent < order) (targetValue : target = base ^ exponent) :
    (search base target order).1 = some exponent ∧
      (search base target order).2 ≤ 2 * ceilingWidth order := by
  have complete := IncrementalBabyTable.table_bounded_log_recovers_exponent base target
    exponent (order - 1) (by omega) targetValue (by rw [exactOrder]; omega)
  change (List.range (Nat.sqrt (order - 1) + 1)).findSome?
    (IncrementalBabyTable.tableGiantStep base target (order - 1) (Nat.sqrt (order - 1) + 1)) =
      some exponent at complete
  have firstPass : (BoundedSearchBudget.firstSomeCount
      (IncrementalBabyTable.tableGiantStep base target (order - 1) (ceilingWidth order))
      (List.range (ceilingWidth order))).1 = some exponent := by
    rw [BoundedSearchBudget.first_some_result, ceiling_width_eq order positive]
    exact complete
  have stable := successful_prefix_stable
    (IncrementalBabyTable.tableGiantStep base target (order - 1) (ceilingWidth order))
    (List.range (ceilingWidth order)) [ceilingWidth order] exponent firstPass
  have budget := BoundedSearchBudget.first_some_count_le
    (IncrementalBabyTable.tableGiantStep base target (order - 1) (ceilingWidth order))
    (List.range (ceilingWidth order))
  simp only [List.length_range] at budget
  simp only [search, List.range_succ, stable]
  exact ⟨firstPass, by omega⟩

theorem search_cost_le (base target : G) (order : Nat) :
    (search base target order).2 ≤ 2 * ceilingWidth order + 1 := by
  have budget := BoundedSearchBudget.first_some_count_le
    (IncrementalBabyTable.tableGiantStep base target (order - 1) (ceilingWidth order))
    (List.range (ceilingWidth order + 1))
  simp only [List.length_range] at budget
  change ceilingWidth order + _ ≤ _
  omega

theorem search_result_eq_bounded (base target : G) (order : Nat)
    (positive : 0 < order) (exactOrder : orderOf base = order) :
    (search base target order).1 =
      (BoundedSearchBudget.boundedLogCounted base target (order - 1)).1 := by
  cases result : (BoundedSearchBudget.boundedLogCounted base target (order - 1)).1 with
  | some candidate =>
      have found := result
      rw [BoundedSearchBudget.counted_search_result] at found
      have valid := IncrementalBabyTable.walk_host_sound _ _ _ _ found
      exact (search_recovers_with_cost base target order candidate positive exactOrder
        (by omega) valid.2.symm).1
  | none =>
      cases found : (search base target order).1 with
      | none => rfl
      | some candidate =>
          have valid := search_sound base target order candidate positive found
          have bounded := BoundedSearchBudget.counted_search_recovers base target candidate
            (order - 1) (by omega) valid.2.symm (by rw [exactOrder]; omega)
          rw [result] at bounded
          cases bounded.1

end Cryptopals.SquarefreeSourceGroupSearch
