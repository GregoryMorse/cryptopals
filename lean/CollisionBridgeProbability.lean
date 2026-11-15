import CollisionRetryExpandable

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionBridgeProbability

open CollisionJouxController

def occupied (population : Nat) (compress : Fin population → Block → Fin population)
    (minimum : Nat) (initial : Fin population) (target : List Block) : Finset (Fin population) :=
  ((CollisionTargetChain.targetEntries compress minimum initial target).map Prod.snd).toFinset

theorem occupied_positive (population : Nat) (compress : Fin population → Block → Fin population)
    (minimum : Nat) (initial : Fin population) (target : List Block) (room : minimum + 1 < target.length) :
    0 < (occupied population compress minimum initial target).card := by
  let state := Joux.iterate compress initial (target.take (minimum + 1))
  have member : (minimum + 1, state) ∈ CollisionTargetChain.targetEntries compress minimum initial target :=
    (CollisionTargetChain.target_entry_iff compress minimum initial target _ _).mpr ⟨by omega, room, rfl⟩
  apply Finset.card_pos.mpr
  refine ⟨state, ?_⟩
  exact List.mem_toFinset.mpr (List.mem_map.mpr ⟨(minimum + 1, state), member, rfl⟩)

theorem source_index_room (levels : Nat) (atLeastTwo : 2 ≤ levels) : levels + 1 < 2 ^ levels := by
  have prior : levels ≤ 2 ^ (levels - 1) := by
    have : levels - 1 < 2 ^ (levels - 1) := Nat.lt_two_pow_self
    omega
  have double : 2 * levels ≤ 2 ^ levels := by
    calc
      _ ≤ 2 * 2 ^ (levels - 1) := Nat.mul_le_mul_left _ prior
      _ = _ := by rw [← Nat.pow_succ']; congr 1; omega
  omega

theorem source_target_positive (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (atLeastTwo : 2 ≤ levels) (initial : Fin population) :
    0 < (occupied population compress levels initial (CollisionExpandablePublic.target levels)).card := by
  apply occupied_positive
  rw [CollisionExpandablePublic.target_count]
  exact source_index_room levels atLeastTwo

/-- Occupied states coincide with the actual last-write-wins bridge cache.
Counting indices instead of these states would give the wrong rate. -/
theorem search_failure_iff_occupied (population : Nat) (compress : Fin population → Block → Fin population)
    (minimum : Nat) (initial expandable : Fin population) (target candidates : List Block) :
    (CollisionExpandableBridge.search compress Fin.val minimum initial expandable target candidates).hit = none ↔
      ∀ block ∈ candidates, compress expandable block ∉ occupied population compress minimum initial target := by
  rw [CollisionExpandableBridge.search_equivalent compress Fin.val Fin.val_injective,
    FiniteCrossSearch.scan_failure_iff]
  constructor
  · intro separate block member hit
    obtain ⟨entry, cached, equal⟩ := List.mem_map.mp (List.mem_toFinset.mp hit)
    exact separate block member entry (List.mem_reverse.mpr cached) equal
  · intro avoids block member entry cached equal
    exact avoids block member (List.mem_toFinset.mpr (List.mem_map.mpr ⟨entry, List.mem_reverse.mp cached, equal⟩))

def trials (population : Nat) (targets : Finset (Fin population)) : Nat :=
  CollisionProbabilityBudget.blockTrials population targets.card * 138

theorem bridge_count_bound (population : Nat) (positivePopulation : 0 < population)
    (targets : Finset (Fin population)) (positiveTargets : 0 < targets.card) :
    Fintype.card {draw : Fin (trials population targets) → Fin population // ∀ index, draw index ∉ targets} * 2 ^ 138 ≤
      Fintype.card (Fin (trials population targets) → Fin population) := by
  classical
  have within : targets.card ≤ population := by simpa using Finset.card_le_univ targets
  have half := CollisionProbabilityBudget.ceiling_block_halves population targets.card positivePopulation positiveTargets within
  have budget := CollisionProbabilityBudget.block_union_budget population targets.card
    (CollisionProbabilityBudget.blockTrials population targets.card) 1 138 0 half (by decide)
  rw [CollisionUniformCounting.avoidance_count, Fintype.card_fun, Fintype.card_fin, Fintype.card_fin]
  simpa only [trials, Nat.add_zero, Nat.one_mul] using budget

theorem bridge_probability (population : Nat) (positivePopulation : 0 < population)
    (targets : Finset (Fin population)) (positiveTargets : 0 < targets.card) :
    (Fintype.card {draw : Fin (trials population targets) → Fin population // ∀ index, draw index ∉ targets} : Rat) /
      (Fintype.card (Fin (trials population targets) → Fin population) : Rat) ≤ (1 : Rat) / (2 : Rat) ^ 138 := by
  have positive : 0 < Fintype.card (Fin (trials population targets) → Fin population) := by
    rw [Fintype.card_fun, Fintype.card_fin]
    exact Nat.pow_pos positivePopulation
  have denominator : (0 : Rat) < (Fintype.card (Fin (trials population targets) → Fin population) : Rat) := by exact_mod_cast positive
  have security : (0 : Rat) < (2 : Rat) ^ 138 := by exact_mod_cast (Nat.pow_pos (by decide) : 0 < 2 ^ 138)
  apply (div_le_div_iff₀ denominator security).mpr
  simp only [one_mul]
  exact_mod_cast bridge_count_bound population positivePopulation targets positiveTargets

theorem ceiling_at_most_population (population good : Nat) (positiveGood : 0 < good) :
    CollisionProbabilityBudget.blockTrials population good ≤ population := by
  have enough : population ≤ population * good := by
    calc
      _ = population * 1 := by simp
      _ ≤ _ := Nat.mul_le_mul_left _ (show 1 ≤ good by omega)
  unfold CollisionProbabilityBudget.blockTrials
  have smaller : (population + good - 1) / good < population + 1 := by
    apply (Nat.div_lt_iff_lt_mul positiveGood).mpr
    rw [Nat.succ_mul]
    omega
  omega

theorem trials_cap (population : Nat) (targets : Finset (Fin population)) (positiveTargets : 0 < targets.card) :
    trials population targets ≤ population * 138 :=
  Nat.mul_le_mul_right _ (ceiling_at_most_population population targets.card positiveTargets)

theorem source_counter_field (population : Nat) (sourceSize : population = 65536)
    (targets : Finset (Fin population)) (positiveTargets : 0 < targets.card) (index : Nat)
    (within : index < trials population targets) : index < 256 ^ 15 := by
  have cap := trials_cap population targets positiveTargets
  have field := CollisionReliabilityController.source_bridge_counter_capacity
  have same : population * 138 = 65536 * (128 + 10) := by omega
  rw [same] at cap
  omega

def candidates (population : Nat) (targets : Finset (Fin population)) : List Block :=
  CollisionExpandableController.counters 112 (trials population targets)

theorem candidates_properties (population : Nat) (targets : Finset (Fin population)) :
    (candidates population targets).length = trials population targets ∧
    CollisionByteMessages.UniformWidth 16 (candidates population targets) ∧
    ∀ block ∈ candidates population targets, block.head? = some (112 : Byte) := by
  refine ⟨CollisionExpandableController.counters_length _ _, CollisionExpandableController.counters_width _ _, ?_⟩
  intro block member
  obtain ⟨index, _, rfl⟩ := List.mem_map.mp member
  exact CollisionCounterEncoding.block_domain _ _

theorem leaf_targets_count (population depth : Nat) (leaves : List (Fin population))
    (unique : leaves.Nodup) (size : leaves.length = 2 ^ depth) :
    leaves.toFinset.card = 2 ^ depth ∧ 0 < leaves.toFinset.card := by
  have count := List.toFinset_card_of_nodup unique
  constructor
  · exact count.trans size
  · rw [count, size]
    exact Nat.pow_pos (by decide)

theorem diamond_event_count (depth : Nat) (bounded : depth ≤ 10) :
    CollisionConstructionCosts.diamondMerges depth + 1 ≤ 1024 := by
  rw [CollisionConstructionCosts.exact_diamond_pair_count]
  exact Nat.pow_le_pow_right (by decide) bounded

theorem expandable_event_count (levels : Nat) (bounded : levels ≤ 12) : levels + 1 ≤ 1024 := by omega

end Cryptopals.CollisionBridgeProbability
