import FiniteCrossSearch

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionSearchSchedule

def budgets (first rounds : Nat) : List Nat :=
  (List.range rounds).map fun index => first * 2 ^ index

theorem budgets_succ (first rounds : Nat) :
    budgets first (rounds + 1) = budgets first rounds ++ [first * 2 ^ rounds] := by
  simp [budgets, List.range_succ]

theorem exact_geometric_sum (first rounds : Nat) :
    (budgets first rounds).sum + first = first * 2 ^ rounds := by
  induction rounds with
  | zero => simp [budgets]
  | succ rounds ih =>
      have next : first * 2 ^ (rounds + 1) = (first * 2 ^ rounds) * 2 := by
        rw [Nat.pow_succ, Nat.mul_assoc]
      rw [budgets_succ, List.sum_append, List.sum_singleton, next]
      omega

/-- Both tables of every attempted batch are charged, including discarded batches. -/
def completeBatchCap (first rounds : Nat) : Nat := (budgets (2 * first) rounds).sum

theorem exact_all_batch_cap (first rounds : Nat) :
    completeBatchCap first (rounds + 1) + 2 * first = 4 * (first * 2 ^ rounds) := by
  have total := exact_geometric_sum (2 * first) (rounds + 1)
  have rearrange : (2 * first) * 2 ^ (rounds + 1) = 4 * (first * 2 ^ rounds) := by
    rw [Nat.pow_succ]
    change (2 * first) * (2 ^ rounds * 2) = (2 * 2) * (first * 2 ^ rounds)
    ac_rfl
  simpa only [completeBatchCap, rearrange] using total

theorem all_batches_within_four_final (first rounds : Nat) :
    completeBatchCap first (rounds + 1) ≤ 4 * (first * 2 ^ rounds) := by
  have total := exact_all_batch_cap first rounds
  omega

theorem all_batches_within_four_maximum (first rounds maximum : Nat)
    (within : first * 2 ^ rounds ≤ maximum) :
    completeBatchCap first (rounds + 1) ≤ 4 * maximum :=
  Nat.le_trans (all_batches_within_four_final first rounds) (Nat.mul_le_mul_left 4 within)

theorem sum_pointwise_bound (actual caps : List Nat) (same : actual.length = caps.length)
    (bounded : ∀ index, (inside : index < actual.length) →
      actual[index] ≤ caps[index]'(by omega)) : actual.sum ≤ caps.sum := by
  induction actual generalizing caps with
  | nil => simp
  | cons value rest ih =>
      cases caps with
      | nil => simp at same
      | cons cap caps =>
          have head := bounded 0 (by simp)
          have tail : rest.sum ≤ caps.sum := ih caps (by simpa using same) (by
            intro index inside
            have capInside : index < caps.length := by simp only [List.length_cons] at same; omega
            have hit := bounded (index + 1) (by simp; omega)
            change rest[index] ≤ caps[index] at hit
            exact hit)
          simp only [List.sum_cons]
          simpa using Nat.add_le_add head tail

theorem cache_slots_bound (first rounds maximum : Nat)
    (within : first * 2 ^ rounds ≤ maximum) (index : Nat) (earlier : index ≤ rounds) :
    first * 2 ^ index ≤ maximum := by
  have power : 2 ^ index ≤ 2 ^ rounds := Nat.pow_le_pow_right (by decide) earlier
  exact Nat.le_trans (Nat.mul_le_mul_left first power) within

/-- A source-shaped Boolean-map counterexample to counting only 2*lastBatch.
The first 16-by-16 batch fails. The next batch fills 32 left slots and hits
on its first right query: 32 + 33 calls, exceeding the reported 64. -/
theorem final_batch_telemetry_can_undercount :
    (FiniteCrossSearch.search (fun value : Nat => decide (16 ≤ value))
      (fun _ : Nat => true) (List.range 16) (List.range 16)).hit = none ∧
    (FiniteCrossSearch.search (fun value : Nat => decide (16 ≤ value))
      (fun _ : Nat => true) (List.range 32) (List.range 32)).hit = some (16, 0) ∧
    (FiniteCrossSearch.search (fun value : Nat => decide (16 ≤ value))
      (fun _ : Nat => true) (List.range 16) (List.range 16)).calls +
      (FiniteCrossSearch.search (fun value : Nat => decide (16 ≤ value))
        (fun _ : Nat => true) (List.range 32) (List.range 32)).calls = 65 ∧
    2 * (32 : Nat) < 65 := by
  decide +kernel

end Cryptopals.CollisionSearchSchedule
