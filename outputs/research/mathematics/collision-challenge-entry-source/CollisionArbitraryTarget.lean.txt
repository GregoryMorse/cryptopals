import CollisionReliabilityPublic

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionArbitraryTarget
open CollisionJouxController

def occupied (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (original : List Block) :=
  CollisionBridgeProbability.occupied population compress levels initial original

def candidates (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (original : List Block) : List Block :=
  CollisionFreshAllocation.manualBlocks 112 original
    (CollisionBridgeProbability.trials population (occupied population compress levels initial original))

theorem target_positive (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (atLeastTwo : 2 ≤ levels) (initial : Fin population) (original : List Block)
    (size : original.length = 2 ^ levels) :
    0 < (occupied population compress levels initial original).card := by
  apply CollisionBridgeProbability.occupied_positive
  rw [size]
  exact CollisionBridgeProbability.source_index_room levels atLeastTwo

theorem candidate_guarantees (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (levels : Nat)
    (atLeastTwo : 2 ≤ levels) (bounded : levels ≤ 12) (initial : Fin population)
    (original : List Block) (size : original.length = 2 ^ levels) :
    (candidates population compress levels initial original).length =
      CollisionBridgeProbability.trials population (occupied population compress levels initial original) ∧
    (candidates population compress levels initial original).Nodup ∧
    CollisionByteMessages.UniformWidth 16 (candidates population compress levels initial original) ∧
    (∀ block ∈ candidates population compress levels initial original, block.head? = some 112) ∧
    ∀ block ∈ candidates population compress levels initial original, block ∉ original := by
  apply CollisionFreshAllocation.manual_blocks_guarantees
  have targetCount := original.toFinset_card_le
  have power : 2 ^ levels ≤ 4096 := Nat.pow_le_pow_right (by decide) bounded
  have trialBound := CollisionBridgeProbability.trials_cap population
    (occupied population compress levels initial original)
    (target_positive population compress levels atLeastTwo initial original size)
  rw [size] at targetCount
  have numeric : 4096 + 65536 * 138 ≤ 256 ^ 15 := by decide +kernel
  omega

def build (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) :=
  CollisionRetryExpandable.build compress (CollisionRetryDiamond.scopedChoice population 23 compress 16 144)
    levels 0 0 initial

def run (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (original : List Block) :
    Option (CollisionExpandablePublic.Result (Fin population)) :=
  match (build population compress levels initial).outcome with
  | none => none
  | some report =>
      let found := CollisionExpandableBridge.search compress Fin.val levels initial report.state original
        (candidates population compress levels initial original)
      match found.hit with
      | none => none
      | some (index, block) =>
          (CollisionExpandablePublic.finish compress initial original
            (CollisionRetryExpandable.stageReport report (build population compress levels initial).calls)
            index block found.calls).toOption

def Correct (population : Nat) (compress : Fin population → Block → Fin population)
    (initial : Fin population) (original : List Block)
    (result : CollisionExpandablePublic.Result (Fin population)) : Prop :=
  result.original = original ∧ CollisionExpandablePublic.Correct compress initial result

theorem returned_correct (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (original : List Block)
    (result : CollisionExpandablePublic.Result (Fin population))
    (returned : run population compress levels initial original = some result) :
    Correct population compress initial original result := by
  cases built : (build population compress levels initial).outcome with
  | none => simp [run, built] at returned
  | some report =>
      cases found : (CollisionExpandableBridge.search compress Fin.val levels initial report.state original
          (candidates population compress levels initial original)).hit with
      | none => simp [run, built, found] at returned
      | some pair =>
          have finished := (CollisionReliabilityPublic.except_output_iff _ result).mp
            (show (CollisionExpandablePublic.finish compress initial original
              (CollisionRetryExpandable.stageReport report (build population compress levels initial).calls)
              pair.1 pair.2 _).toOption = some result by simpa only [run, built, found] using returned)
          obtain ⟨data, correct⟩ := CollisionExpandablePublic.finish_facts compress initial original _ pair.1 pair.2 _ result finished
          refine ⟨?_, correct⟩
          rw [data]
          rfl

theorem returns_on_hit (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (levels : Nat)
    (atLeastTwo : 2 ≤ levels) (bounded : levels ≤ 12) (initial : Fin population)
    (original : List Block) (size : original.length = 2 ^ levels)
    (width : CollisionByteMessages.UniformWidth 16 original)
    (report : CollisionRetryExpandable.Expansion (Fin population))
    (built : (build population compress levels initial).outcome = some report)
    (index : Nat) (block : Block)
    (found : (CollisionExpandableBridge.search compress Fin.val levels initial report.state original
      (candidates population compress levels initial original)).hit = some (index, block)) :
    ∃ result, run population compress levels initial original = some result ∧
      Correct population compress initial original result := by
  have guarantees := candidate_guarantees population sourceSize compress levels atLeastTwo bounded initial original size
  have member := (CollisionExpandableBridge.search_sound compress Fin.val Fin.val_injective levels initial report.state
    original _ index block found).2.2.1
  have sound := CollisionRetryDiamond.scoped_choice_sound population 23 compress 16 144
  have actualBuilt : (CollisionRetryExpandable.build compress
      (CollisionRetryDiamond.scopedChoice population 23 compress 16 144) levels 0 0 initial).outcome = some report := built
  have forgedWidth := CollisionRetryExpandable.assembly_width compress _ sound levels 0 0 initial report actualBuilt
    original index block width (guarantees.2.2.1 block member)
  obtain ⟨sameLength, sameDigest⟩ := CollisionRetryExpandable.assembly_correct compress _ sound Fin.val Fin.val_injective
    levels 0 0 initial report actualBuilt original _ index block found (by omega) CollisionExpandablePublic.padding
  have distinct : (CollisionExpandableBridge.assemble report.stages index block original).flatten ≠ original.flatten := by
    intro equal
    have sameBlocks := CollisionByteMessages.flatten_injective 16 (by decide) _ _ forgedWidth width equal
    have present : block ∈ CollisionExpandableBridge.assemble report.stages index block original := by
      simp [CollisionExpandableBridge.assemble]
    exact guarantees.2.2.2.2 block member (sameBlocks ▸ present)
  have bytesEqual : (CollisionExpandableBridge.assemble report.stages index block original).flatten.length = original.flatten.length := by
    rw [CollisionByteMessages.flatten_length 16 _ forgedWidth, CollisionByteMessages.flatten_length 16 _ width, sameLength]
  have finish : ∃ result, CollisionExpandablePublic.finish compress initial original
      (CollisionRetryExpandable.stageReport report (build population compress levels initial).calls)
      index block (CollisionExpandableBridge.search compress Fin.val levels initial report.state original
        (candidates population compress levels initial original)).calls = .ok result := by
    simp [CollisionExpandablePublic.finish, CollisionRetryExpandable.stageReport, distinct, bytesEqual,
      CollisionExpandablePublic.digest, sameDigest]
  obtain ⟨result, finished⟩ := finish
  have returned : run population compress levels initial original = some result := by
    simp only [run, built, found, finished, Except.toOption]
  exact ⟨result, returned, returned_correct population compress levels initial original result returned⟩

def prepared (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (levels : Nat)
    (atLeastTwo : 2 ≤ levels) (bounded : levels ≤ 12) (initial : Fin population)
    (original : List Block) (size : original.length = 2 ^ levels)
    (report : CollisionRetryExpandable.Expansion (Fin population)) :
    CollisionReliabilityPublic.BridgeContext population where
  state := report.state
  targets := occupied population compress levels initial original
  positive := target_positive population compress levels atLeastTwo initial original size
  candidates := candidates population compress levels initial original
  size := (candidate_guarantees population sourceSize compress levels atLeastTwo bounded initial original size).1

def context (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (levels : Nat)
    (atLeastTwo : 2 ≤ levels) (bounded : levels ≤ 12) (initial : Fin population)
    (original : List Block) (size : original.length = 2 ^ levels) :
    Option (CollisionReliabilityPublic.BridgeContext population) :=
  (build population compress levels initial).outcome.map
    (prepared population sourceSize compress levels atLeastTwo bounded initial original size)

variable {Universe : Type} [Fintype Universe]

noncomputable def failure (population : Nat)
    (compress : Universe → Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (original : List Block) : Finset Universe :=
  CollisionReliabilityPublic.wrongOrNone (fun sample => run population (compress sample) levels initial original)
    (fun sample => Correct population (compress sample) initial original)

theorem failure_covered [DecidableEq Universe] (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat)
    (atLeastTwo : 2 ≤ levels) (bounded : levels ≤ 12) (initial : Fin population)
    (original : List Block) (size : original.length = 2 ^ levels)
    (width : CollisionByteMessages.UniformWidth 16 original) :
    failure population compress levels initial original ⊆
      CollisionRequestExpandable.buildFailure population compress levels initial ∪
      CollisionReliabilityPublic.bridgeEvent population compress
        (fun sample => context population sourceSize (compress sample) levels atLeastTwo bounded initial original size) := by
  intro sample member
  have empty := (CollisionReliabilityPublic.wrong_or_none_iff _ _
    (fun value result returned => returned_correct population (compress value) levels initial original result returned)
    sample).mp member
  cases built : (build population (compress sample) levels initial).outcome with
  | none =>
      apply Finset.mem_union_left
      simp only [CollisionRequestExpandable.buildFailure, Finset.mem_filter, Finset.mem_univ, true_and]
      change (build population (compress sample) levels initial).outcome.isNone = true
      rw [built]
      rfl
  | some report =>
      cases found : (CollisionExpandableBridge.search (compress sample) Fin.val levels initial report.state original
          (candidates population (compress sample) levels initial original)).hit with
      | none =>
          apply Finset.mem_union_right
          apply (CollisionReliabilityPublic.bridge_event_iff population compress _ sample).mpr
          refine ⟨prepared population sourceSize (compress sample) levels atLeastTwo bounded initial original size report,
            ?_, ?_⟩
          · simp only [context, built, Option.map_some]
          · exact (CollisionBridgeProbability.search_failure_iff_occupied population (compress sample)
              levels initial report.state original _).mp found
      | some pair =>
          obtain ⟨result, returned, _⟩ := returns_on_hit population sourceSize (compress sample) levels atLeastTwo bounded
            initial original size width report built pair.1 pair.2 found
          rw [empty] at returned
          cases returned

theorem failure_count [DecidableEq Universe] (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat)
    (atLeastTwo : 2 ≤ levels) (bounded : levels ≤ 12) (initial : Fin population)
    (original : List Block) (size : original.length = 2 ^ levels)
    (width : CollisionByteMessages.UniformWidth 16 original)
    (offlineModel : CollisionRequestExpandable.FreshModel population compress levels initial)
    (onlineModel : CollisionReliabilityPublic.BridgeFreshModel population compress
      (fun sample => context population sourceSize (compress sample) levels atLeastTwo bounded initial original size)) :
    (failure population compress levels initial original).card * 2 ^ 128 ≤ Fintype.card Universe := by
  apply CollisionReliabilityPublic.whole_count_bound _ _ _
    (failure_covered population sourceSize compress levels atLeastTwo bounded initial original size width)
  · exact CollisionRequestExpandable.build_failure_bound population sourceSize compress levels bounded initial offlineModel
  · exact CollisionReliabilityPublic.bridge_model_bound population (by omega) compress _ onlineModel

theorem failure_probability [DecidableEq Universe] [Nonempty Universe]
    (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat)
    (atLeastTwo : 2 ≤ levels) (bounded : levels ≤ 12) (initial : Fin population)
    (original : List Block) (size : original.length = 2 ^ levels)
    (width : CollisionByteMessages.UniformWidth 16 original)
    (offlineModel : CollisionRequestExpandable.FreshModel population compress levels initial)
    (onlineModel : CollisionReliabilityPublic.BridgeFreshModel population compress
      (fun sample => context population sourceSize (compress sample) levels atLeastTwo bounded initial original size)) :
    ((failure population compress levels initial original).card : Rat) / (Fintype.card Universe : Rat) ≤
      1 / (2 : Rat) ^ 128 :=
  CollisionReliabilityPublic.count_probability _
    (failure_count population sourceSize compress levels atLeastTwo bounded initial original size width offlineModel onlineModel)

end Cryptopals.CollisionArbitraryTarget
