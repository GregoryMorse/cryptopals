import CollisionSearchSchedule

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionConstructionCosts

open CollisionSearchSchedule

theorem sum_uniform_cap (work : List Nat) (cap : Nat)
    (bounded : ∀ amount ∈ work, amount ≤ cap) : work.sum ≤ work.length * cap := by
  induction work with
  | nil => simp
  | cons amount rest ih =>
      have head := bounded amount (by simp)
      have tail := ih (fun value member => bounded value (List.mem_cons_of_mem _ member))
      simp only [List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

/-- A schedule entry records the first batch and the exponent of its final batch. -/
def crossWork (schedules : List (Nat × Nat)) : Nat :=
  (schedules.map fun entry => completeBatchCap entry.1 (entry.2 + 1)).sum

theorem complete_cross_work_bound (schedules : List (Nat × Nat)) (maximum : Nat)
    (within : ∀ entry ∈ schedules, entry.1 * 2 ^ entry.2 ≤ maximum) :
    crossWork schedules ≤ schedules.length * (4 * maximum) := by
  unfold crossWork
  have bound := sum_uniform_cap
    (schedules.map fun entry => completeBatchCap entry.1 (entry.2 + 1)) (4 * maximum) (by
      intro amount member
      obtain ⟨entry, source, rfl⟩ := List.mem_map.mp member
      exact all_batches_within_four_maximum entry.1 entry.2 maximum (within entry source))
  simpa using bound

def cascadeScores (levels : Nat) : Nat :=
  ((List.range levels).map fun index => 2 ^ (index + 1) * (index + 2)).sum

theorem cascade_all_levels_score_bound (levels : Nat) :
    cascadeScores levels ≤ levels * (2 ^ levels * (levels + 1)) := by
  unfold cascadeScores
  have bound := sum_uniform_cap
    ((List.range levels).map fun index => 2 ^ (index + 1) * (index + 2))
    (2 ^ levels * (levels + 1)) (by
      intro amount member
      obtain ⟨index, source, rfl⟩ := List.mem_map.mp member
      have earlier := List.mem_range.mp source
      exact Nat.mul_le_mul (Nat.pow_le_pow_right (by decide) (by omega)) (by omega))
  simpa using bound

/-- Pair construction, every G-scoring pass and the final F/G verification.
The final factor includes the first F digest, all materialized F digests,
and two F plus two G digest checks. Complete blocks add one padding block. -/
def cascadeProgramCap (levels fStates : Nat) : Nat :=
  levels * (fStates + 1) + cascadeScores levels + (2 ^ levels + 5) * (levels + 1)

theorem complete_cascade_program_bound (levels fStates : Nat) :
    cascadeProgramCap levels fStates ≤
      levels * (fStates + 1) + levels * (2 ^ levels * (levels + 1)) +
        (2 ^ levels + 5) * (levels + 1) :=
  Nat.add_le_add_right (Nat.add_le_add_left (cascade_all_levels_score_bound levels)
    (levels * (fStates + 1))) _

theorem cascade_materialized_blocks (levels : Nat) :
    (List.replicate (2 ^ levels) levels).sum = 2 ^ levels * levels := by
  have repeated : ∀ count : Nat, (List.replicate count levels).sum = count * levels := by
    intro count
    induction count with
    | zero => simp
    | succ count ih =>
        simp only [List.replicate_succ, List.sum_cons, Nat.add_mul, Nat.one_mul]
        rw [ih]
        omega
  exact repeated (2 ^ levels)

def dummyBlocks (levels : Nat) : Nat := (budgets 1 levels).sum

theorem exact_expandable_dummy_work (levels : Nat) : dummyBlocks levels + 1 = 2 ^ levels := by
  simpa [dummyBlocks] using exact_geometric_sum 1 levels

theorem expandable_all_stage_storage (levels : Nat) :
    levels + (levels + dummyBlocks levels) + 1 = 2 * levels + 2 ^ levels := by
  have exact := exact_expandable_dummy_work levels
  omega

/-- Includes target preprocessing, bounded bridge search and both final digest
computations. The reported stage/bridge counter alone omits some of these. -/
def expandableProgramCap (schedules : List (Nat × Nat)) (levels targetBlocks states : Nat) : Nat :=
  crossWork schedules + dummyBlocks levels + (targetBlocks - 1) +
    (states + 1) + 2 * (targetBlocks + 1)

theorem complete_expandable_program_bound
    (schedules : List (Nat × Nat)) (levels targetBlocks states : Nat)
    (stageCount : schedules.length = levels) (positiveTarget : 0 < targetBlocks)
    (within : ∀ entry ∈ schedules, entry.1 * 2 ^ entry.2 ≤ states) :
    expandableProgramCap schedules levels targetBlocks states ≤
      levels * (4 * states) + 2 ^ levels + 3 * targetBlocks + states + 1 := by
  have cross := complete_cross_work_bound schedules states within
  rw [stageCount] at cross
  have dummy := exact_expandable_dummy_work levels
  unfold expandableProgramCap
  omega

/-- Every level halves the number of states. There are 2^depth-1 pair merges. -/
def diamondMerges (depth : Nat) : Nat := (budgets 1 depth).sum

theorem exact_diamond_pair_count (depth : Nat) : diamondMerges depth + 1 = 2 ^ depth := by
  simpa [diamondMerges] using exact_geometric_sum 1 depth

theorem exact_sparse_diamond_edges (depth : Nat) :
    2 * diamondMerges depth + 2 = 2 ^ (depth + 1) := by
  have pairs := exact_diamond_pair_count depth
  rw [Nat.pow_succ]
  omega

/-- The manual route stores depth dense arrays of state-space size, not just
the nonempty edges. This bound counts slots and makes no byte-RAM claim. -/
theorem dense_diamond_storage (levels : List (List (Option (Nat × Nat)))) (states : Nat)
    (sameWidth : ∀ level ∈ levels, level.length = states) :
    (levels.map List.length).sum = levels.length * states := by
  induction levels with
  | nil => simp
  | cons level rest ih =>
      have head := sameWidth level (by simp)
      have tail := ih (fun entry member => sameWidth entry (List.mem_cons_of_mem _ member))
      simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul]
      rw [head, tail, Nat.add_comm]

/-- Root padding, prefix hashing, bridge scan and final padded digest. Reading
the saved path does not recompute its compression calls. -/
def herdingProgramCap (schedules : List (Nat × Nat)) (prefixBlocks depth states : Nat) : Nat :=
  crossWork schedules + 1 + prefixBlocks + (states + 1) + (prefixBlocks + 1 + depth + 1)

theorem complete_herding_program_bound
    (schedules : List (Nat × Nat)) (prefixBlocks depth states : Nat)
    (mergeCount : schedules.length = diamondMerges depth)
    (within : ∀ entry ∈ schedules, entry.1 * 2 ^ entry.2 ≤ states) :
    herdingProgramCap schedules prefixBlocks depth states ≤
      diamondMerges depth * (4 * states) + states + 2 * prefixBlocks + depth + 4 := by
  have cross := complete_cross_work_bound schedules states within
  rw [mergeCount] at cross
  unfold herdingProgramCap
  omega

theorem aligned_toy_padding (blocks : Nat) :
    (-((16 : Int) * blocks + 9)) % 16 = 7 := by omega

end Cryptopals.CollisionConstructionCosts
