import CollisionHerdingController
import CollisionDiamondFailure

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionHerdingPublic

open CollisionJouxController CollisionDiamondMerge CollisionDiamondController

abbrev HashState := Byte × Byte

def leaf (index : Nat) : HashState := (BitVec.ofNat 8 (index / 256), BitVec.ofNat 8 index)
def leaves (depth : Nat) := (List.range (2 ^ depth)).map leaf

theorem leaf_bytes (index : Nat) :
    [(leaf index).1, (leaf index).2] = CollisionCounterEncoding.fixedBytes 2 index := rfl

theorem leaf_index (index : Nat) (inside : index < 65536) :
    CollisionCacheRepresentation.pairIndex (leaf index) = index := by
  have upper : index / 256 < 256 := by omega
  simp only [leaf, CollisionCacheRepresentation.pairIndex, BitVec.toNat_ofNat, Nat.mod_eq_of_lt upper]
  omega

theorem leaves_count (depth : Nat) : (leaves depth).length = 2 ^ depth := by simp [leaves]

theorem leaves_distinct (depth : Nat) (capacity : 2 ^ depth ≤ 65536) : (leaves depth).Nodup := by
  apply FiniteCollisionSearch.map_nodup_of_injective leaf (List.range (2 ^ depth)) List.nodup_range
  intro left leftIn right rightIn equal
  have leftBound := List.mem_range.mp leftIn
  have rightBound := List.mem_range.mp rightIn
  have same := congrArg CollisionCacheRepresentation.pairIndex equal
  simpa only [leaf_index left (by omega), leaf_index right (by omega)] using same

def Admitted (depth : Nat) : Prop := 1 ≤ depth ∧ depth ≤ 10 ∧ 2 ^ depth ≤ 65536

instance (depth : Nat) : Decidable (Admitted depth) := inferInstanceAs (Decidable (_ ∧ _ ∧ _))

def build (compress : HashState → Block → HashState) (depth : Nat) : Run (Diamond HashState) :=
  if Admitted depth then
    CollisionDiamondController.build compress CollisionCacheRepresentation.pairIndex 256 9 depth 0 (leaves depth)
  else ⟨.error .shape, 0⟩

def candidates := CollisionCounterEncoding.candidates (80 : Byte) 65536

theorem source_build_certified (compress : HashState → Block → HashState) (depth : Nat)
    (diamond : Diamond HashState) (returned : (build compress depth).outcome = .ok diamond) :
    Admitted depth ∧ diamond.levels.length = depth ∧ Certified compress (leaves depth) diamond.levels diamond.root := by
  by_cases valid : Admitted depth
  · have actual : (CollisionDiamondController.build compress CollisionCacheRepresentation.pairIndex
        256 9 depth 0 (leaves depth)).outcome = .ok diamond := by
      simpa only [build, ite_eq_left valid] using returned
    obtain ⟨count, certified⟩ := build_certified compress CollisionCacheRepresentation.pairIndex
      CollisionCacheRepresentation.pair_index_injective 256 9 depth 0 (leaves depth) diamond actual
    exact ⟨valid, count, certified⟩
  · simp [build, valid] at returned

theorem source_offline_work (compress : HashState → Block → HashState) (depth : Nat) :
    (build compress depth).calls ≤ CollisionConstructionCosts.diamondMerges depth * 262144 := by
  by_cases valid : Admitted depth
  · have bound := CollisionDiamondController.complete_work_bound compress CollisionCacheRepresentation.pairIndex
      CollisionCacheRepresentation.pair_index_injective 256 9 depth 0 (leaves depth) (leaves_count depth)
    have batches := CollisionSearchSchedule.all_batches_within_four_maximum 256 8 65536 (by decide +kernel)
    have total := bound.trans (Nat.mul_le_mul_left (CollisionConstructionCosts.diamondMerges depth) batches)
    simpa only [build, ite_eq_left valid] using total
  · simp [build, valid]

theorem source_physical_keys (compress : HashState → Block → HashState) (depth : Nat)
    (diamond : Diamond HashState) (returned : (build compress depth).outcome = .ok diamond) :
    ∀ level ∈ diamond.levels, (level.edges.map fun edge => CollisionCacheRepresentation.pairIndex edge.1).Nodup ∧
      ∀ key ∈ level.edges.map (fun edge => CollisionCacheRepresentation.pairIndex edge.1), key < 65536 := by
  obtain ⟨valid, _, certified⟩ := source_build_certified compress depth diamond returned
  have unique := CollisionDiamondPaths.certified_physical_keys_unique compress CollisionCacheRepresentation.pairIndex
    CollisionCacheRepresentation.pair_index_injective (leaves depth) (leaves_distinct depth valid.2.2)
    diamond.levels diamond.root certified
  intro level member
  exact ⟨unique level member, CollisionDiamondEdges.physical_keys_bounded CollisionCacheRepresentation.pairIndex
    65536 CollisionCacheRepresentation.pair_index_range level⟩

theorem source_sparse_storage (compress : HashState → Block → HashState) (depth : Nat)
    (diamond : Diamond HashState) (returned : (build compress depth).outcome = .ok diamond) :
    (diamond.levels.map fun level => level.edges.length).sum + 2 = 2 ^ (depth + 1) := by
  obtain ⟨_, count, certified⟩ := source_build_certified compress depth diamond returned
  have sparse := CollisionDiamondPaths.certified_sparse_edges compress (leaves depth) diamond.levels diamond.root certified
    (by rw [count, leaves_count])
  rw [sparse, count]
  exact CollisionConstructionCosts.exact_sparse_diamond_edges depth

theorem source_dense_storage (compress : HashState → Block → HashState) (depth : Nat)
    (diamond : Diamond HashState) (returned : (build compress depth).outcome = .ok diamond) :
    ((diamond.levels.map fun _ => (List.replicate 65536 (none : Option (Block × HashState))).length).sum) = depth * 65536 := by
  rw [CollisionDiamondPaths.dense_level_slots, (source_build_certified compress depth diamond returned).2.1]

theorem source_generated_path (compress : HashState → Block → HashState) (depth : Nat)
    (diamond : Diamond HashState) (returned : (build compress depth).outcome = .ok diamond)
    (state : HashState) (member : state ∈ leaves depth) :
    ∃ path, CollisionDiamondPaths.read CollisionCacheRepresentation.pairIndex diamond.levels state = some (path, diamond.root) ∧
      path.length = depth ∧ CollisionByteMessages.UniformWidth 16 path ∧ Joux.iterate compress state path = diamond.root := by
  obtain ⟨valid, count, certified⟩ := source_build_certified compress depth diamond returned
  obtain ⟨path, saved, length, width, reaches⟩ := CollisionDiamondPaths.certified_path compress CollisionCacheRepresentation.pairIndex
    CollisionCacheRepresentation.pair_index_injective (leaves depth) diamond.levels diamond.root certified state member
  exact ⟨path, saved, length.trans count, width, reaches⟩

theorem price_composition (offline online limit prefixLength stateBudget depth : Nat)
    (precompute : offline ≤ limit) (recording : online ≤ 2 * prefixLength + (stateBudget + 1) + depth + 2) :
    offline + 1 + online ≤ limit + stateBudget + 2 * prefixLength + depth + 4 := by omega

theorem source_complete_work (compress : HashState → Block → HashState) (depth : Nat)
    (diamond : Diamond HashState) (returned : (build compress depth).outcome = .ok diamond)
    (prefixBlocks : List Block) :
    (build compress depth).calls + 1 +
        (CollisionHerdingController.reveal compress CollisionCacheRepresentation.pairIndex (0, 0)
          (leaves depth) diamond prefixBlocks candidates).calls ≤
      CollisionConstructionCosts.diamondMerges depth * 262144 + 65536 + 2 * prefixBlocks.length + depth + 4 := by
  have bound := CollisionHerdingController.reveal_work_bound compress CollisionCacheRepresentation.pairIndex
    CollisionCacheRepresentation.pair_index_injective (0, 0) (leaves depth) diamond prefixBlocks candidates
  have count : candidates.length = 65536 + 1 := CollisionCounterEncoding.candidates_count 80 65536
  rw [count, (source_build_certified compress depth diamond returned).2.1] at bound
  exact price_composition _ _ _ _ _ _ (source_offline_work compress depth) bound

theorem source_shape_failure_impossible (compress : HashState → Block → HashState) (depth : Nat)
    (valid : Admitted depth) : (build compress depth).outcome ≠ .error .shape := by
  simp only [build, ite_eq_left valid]
  exact CollisionDiamondFailure.build_shape_impossible compress CollisionCacheRepresentation.pairIndex
    CollisionCacheRepresentation.pair_index_injective 256 9 depth 0 (leaves depth) (leaves_count depth)

theorem source_prediction (compress : HashState → Block → HashState) (depth : Nat)
    (diamond : Diamond HashState) (built : (build compress depth).outcome = .ok diamond)
    (prefixBlocks : List Block) (prefixWidth : CollisionByteMessages.UniformWidth 16 prefixBlocks)
    (state : HashState) (block : Block)
    (hit : (CollisionHerdingController.bridge compress CollisionCacheRepresentation.pairIndex (0, 0)
      prefixBlocks (leaves depth) candidates).hit = some (state, block)) :
    ∃ prediction, (CollisionHerdingController.reveal compress CollisionCacheRepresentation.pairIndex (0, 0)
        (leaves depth) diamond prefixBlocks candidates).outcome = .ok prediction ∧
      prediction.commitment = CollisionHerdingController.commitment compress diamond prefixBlocks.length ∧
      prediction.revealed.flatten.length = 16 * (prefixBlocks.length + 1 + depth) ∧
      prefixBlocks.flatten <+: prediction.revealed.flatten ∧
      Joux.iterate compress (0, 0) (prediction.revealed ++ CollisionHerdingController.padding prediction.revealed.length) =
        prediction.commitment := by
  have valid := (source_build_certified compress depth diamond built).1
  have actual : (CollisionDiamondController.build compress CollisionCacheRepresentation.pairIndex
      256 9 depth 0 (leaves depth)).outcome = .ok diamond := by simpa only [build, ite_eq_left valid] using built
  obtain ⟨prediction, returned, length, published, digest, path, message, _, pathWidth⟩ :=
    CollisionHerdingController.reveal_on_generated_hit compress CollisionCacheRepresentation.pairIndex
      CollisionCacheRepresentation.pair_index_injective 256 9 depth 0 (0, 0) (leaves depth) diamond actual
      prefixBlocks candidates state block hit
  have inCandidates := (CollisionHerdingController.bridge_sound compress CollisionCacheRepresentation.pairIndex
    CollisionCacheRepresentation.pair_index_injective (0, 0) prefixBlocks (leaves depth) candidates state block hit).2.1
  have blockWidth := CollisionCounterEncoding.candidates_width 80 65536 block inCandidates
  have messageWidth : CollisionByteMessages.UniformWidth 16 prediction.revealed := by
    rw [message]
    intro value member
    simp only [List.mem_append, List.mem_singleton] at member
    rcases member with (before | rfl) | after
    · exact prefixWidth value before
    · exact blockWidth
    · exact pathWidth value after
  refine ⟨prediction, returned, published, ?_, ?_, digest⟩
  · rw [CollisionByteMessages.flatten_length 16 _ messageWidth, length, Nat.mul_comm]
  · refine ⟨([block] ++ path).flatten, ?_⟩
    simp only [message, List.flatten_append, List.append_assoc]

theorem source_online_failure_iff (compress : HashState → Block → HashState) (depth : Nat)
    (diamond : Diamond HashState) (built : (build compress depth).outcome = .ok diamond) (prefixBlocks : List Block) :
    (¬ ∃ prediction, (CollisionHerdingController.reveal compress CollisionCacheRepresentation.pairIndex (0, 0)
      (leaves depth) diamond prefixBlocks candidates).outcome = .ok prediction) ↔
      ∀ block ∈ candidates, compress (Joux.iterate compress (0, 0) prefixBlocks) block ∉ leaves depth := by
  have valid := (source_build_certified compress depth diamond built).1
  have actual : (CollisionDiamondController.build compress CollisionCacheRepresentation.pairIndex
      256 9 depth 0 (leaves depth)).outcome = .ok diamond := by simpa only [build, ite_eq_left valid] using built
  rw [CollisionHerdingController.no_prediction_iff_bridge_failure compress CollisionCacheRepresentation.pairIndex
    CollisionCacheRepresentation.pair_index_injective 256 9 depth 0 (0, 0) (leaves depth) diamond actual]
  exact CollisionHerdingController.bridge_failure_iff compress CollisionCacheRepresentation.pairIndex
    CollisionCacheRepresentation.pair_index_injective (0, 0) prefixBlocks (leaves depth) candidates

/-- Even perfect cross-image intersection does not prevent a duplicate
parent: the native rejection must be counted as a separate failure event. -/
theorem constant_map_duplicate_parent :
    (CollisionDiamondController.build (fun _ : Fin 4 => fun _ : Block => (0 : Fin 4)) Fin.val
      1 1 2 0 [0, 1, 2, 3]).outcome = .error CollisionDiamondMerge.Failure.duplicateParent ∧
    (CollisionDiamondController.build (fun _ : Fin 4 => fun _ : Block => (0 : Fin 4)) Fin.val
      1 1 2 0 [0, 1, 2, 3]).calls = 4 := by constructor <;> rfl

end Cryptopals.CollisionHerdingPublic
