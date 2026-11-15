import CollisionExpandableBridge
import CollisionCascadePublic

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionExpandablePublic

open CollisionJouxController

variable {State : Type} [DecidableEq State]

abbrev padding := CollisionCascadePublic.padding

def target (levels : Nat) : List Block := CollisionExpandableController.counters 96 (2 ^ levels)
def candidates (states : Nat) : List Block := CollisionCounterEncoding.candidates 112 states

theorem target_count (levels : Nat) : (target levels).length = 2 ^ levels :=
  CollisionExpandableController.counters_length _ _

theorem target_domain (levels : Nat) (block : Block) (member : block ∈ target levels) :
    block.head? = some 96 := by
  obtain ⟨value, _, rfl⟩ := List.mem_map.mp member
  exact CollisionCounterEncoding.block_domain _ _

theorem bridge_domain (states : Nat) (block : Block) (member : block ∈ candidates states) :
    block.head? = some 112 := by
  obtain ⟨value, _, rfl⟩ := List.mem_map.mp member
  exact CollisionCounterEncoding.block_domain _ _

inductive Failure where
  | parameters | stages | bridge | identical | length | digest
deriving DecidableEq, Repr

structure Result (State : Type) where
  original : List Block
  forged : List Block
  digest : State
  bridgeIndex : Nat
  calls : Nat

def digest (compress : State → Block → State) (initial : State) (message : List Block) : State :=
  Joux.iterate compress initial (message ++ padding message.length)

def pack (original forged : List Block) (common : State) (index stageCalls bridgeCalls : Nat) : Result State :=
  ⟨original, forged, common, index, stageCalls + (original.length - 1) + bridgeCalls +
    (original ++ padding original.length).length + (forged ++ padding forged.length).length⟩

def finish (compress : State → Block → State) (initial : State) (original : List Block)
    (stages : CollisionExpandableController.Report State) (index : Nat) (bridge : Block)
    (bridgeCalls : Nat) : Except Failure (Result State) :=
  let forged := CollisionExpandableBridge.assemble stages.stages index bridge original
  let common := digest compress initial original
  let checked := digest compress initial forged
  if forged.flatten = original.flatten then .error .identical
  else if forged.flatten.length ≠ original.flatten.length then .error .length
  else if checked ≠ common then .error .digest
  else .ok (pack original forged common index stages.calls bridgeCalls)

def run (compress : State → Block → State) (encode : State → Nat)
    (first rounds levels states : Nat) (initial : State) : Except Failure (Result State) :=
  match CollisionExpandableController.build compress encode first rounds levels 0 initial with
  | none => .error .stages
  | some stages =>
      let bridgeSearch := CollisionExpandableBridge.search compress encode levels initial stages.state
        (target levels) (candidates states)
      match bridgeSearch.hit with
      | none => .error .bridge
      | some (index, bridge) => finish compress initial (target levels) stages index bridge bridgeSearch.calls

def Correct (compress : State → Block → State) (initial : State) (result : Result State) : Prop :=
  result.forged.flatten ≠ result.original.flatten ∧
  result.forged.flatten.length = result.original.flatten.length ∧
  digest compress initial result.forged = result.digest ∧
  digest compress initial result.original = result.digest

theorem finish_facts (compress : State → Block → State) (initial : State) (original : List Block)
    (stages : CollisionExpandableController.Report State) (index : Nat) (bridge : Block)
    (bridgeCalls : Nat) (result : Result State)
    (returned : finish compress initial original stages index bridge bridgeCalls = .ok result) :
    result = pack original (CollisionExpandableBridge.assemble stages.stages index bridge original)
      (digest compress initial original) index stages.calls bridgeCalls ∧ Correct compress initial result := by
  dsimp only [finish] at returned
  split at returned
  · cases returned
  · rename_i different
    split at returned
    · cases returned
    · rename_i sameLength
      split at returned
      · cases returned
      · rename_i sameDigest
        have equal := Except.ok.inj returned
        subst result
        exact ⟨rfl, different, not_not.mp sameLength, not_not.mp sameDigest, rfl⟩

theorem run_sound (compress : State → Block → State) (encode : State → Nat)
    (first rounds levels states : Nat) (initial : State) (result : Result State)
    (returned : run compress encode first rounds levels states initial = .ok result) :
    Correct compress initial result := by
  cases built : CollisionExpandableController.build compress encode first rounds levels 0 initial with
  | none => simp [run, built] at returned
  | some stages =>
      cases found : (CollisionExpandableBridge.search compress encode levels initial stages.state
          (target levels) (candidates states)).hit with
      | none => simp [run, built, found] at returned
      | some pair =>
          exact (finish_facts compress initial (target levels) stages pair.1 pair.2 _ result
            (by simpa only [run, built, found] using returned)).2

theorem assembly_distinct (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels states : Nat) (initial : State)
    (stages : CollisionExpandableController.Report State)
    (built : CollisionExpandableController.build compress encode first rounds levels 0 initial = some stages)
    (index : Nat) (bridge : Block)
    (found : (CollisionExpandableBridge.search compress encode levels initial stages.state
      (target levels) (candidates states)).hit = some (index, bridge)) :
    (CollisionExpandableBridge.assemble stages.stages index bridge (target levels)).flatten ≠ (target levels).flatten := by
  obtain ⟨_, _, member, _⟩ := CollisionExpandableBridge.search_sound compress encode injective levels initial stages.state
    (target levels) (candidates states) index bridge found
  have targetWidth : CollisionByteMessages.UniformWidth 16 (target levels) :=
    CollisionExpandableController.counters_width 96 (2 ^ levels)
  have forgedWidth := CollisionExpandableBridge.assembly_width compress encode injective first rounds levels 0 initial
    stages built (target levels) index bridge targetWidth (CollisionCounterEncoding.candidates_width 112 states bridge member)
  intro sameBytes
  have sameBlocks := CollisionByteMessages.flatten_injective 16 (by decide) _ _ forgedWidth targetWidth sameBytes
  have bridgeIn : bridge ∈ CollisionExpandableBridge.assemble stages.stages index bridge (target levels) := by
    simp [CollisionExpandableBridge.assemble]
  have targetHead := target_domain levels bridge (sameBlocks ▸ bridgeIn)
  have bridgeHead := bridge_domain states bridge member
  have impossible : (96 : Byte) = 112 := Option.some.inj (targetHead.symm.trans bridgeHead)
  exact (by decide : (96 : Byte) ≠ 112) impossible

theorem run_returns_on_hit (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels states : Nat) (initial : State)
    (stages : CollisionExpandableController.Report State)
    (built : CollisionExpandableController.build compress encode first rounds levels 0 initial = some stages)
    (index : Nat) (bridge : Block)
    (found : (CollisionExpandableBridge.search compress encode levels initial stages.state
      (target levels) (candidates states)).hit = some (index, bridge)) :
    ∃ result, run compress encode first rounds levels states initial = .ok result ∧
      Correct compress initial result := by
  have distinct := assembly_distinct compress encode injective first rounds levels states initial stages built index bridge found
  obtain ⟨sameLength, sameDigest⟩ := CollisionExpandableBridge.assembly_correct compress encode injective
    first rounds levels 0 initial stages built (target levels) (candidates states) index bridge found
    (by rw [target_count]; omega) padding
  obtain ⟨_, _, member, _⟩ := CollisionExpandableBridge.search_sound compress encode injective levels initial stages.state
    (target levels) (candidates states) index bridge found
  have targetWidth : CollisionByteMessages.UniformWidth 16 (target levels) :=
    CollisionExpandableController.counters_width 96 (2 ^ levels)
  have forgedWidth := CollisionExpandableBridge.assembly_width compress encode injective first rounds levels 0 initial
    stages built (target levels) index bridge targetWidth (CollisionCounterEncoding.candidates_width 112 states bridge member)
  have byteLength : (CollisionExpandableBridge.assemble stages.stages index bridge (target levels)).flatten.length =
      (target levels).flatten.length := by
    rw [CollisionByteMessages.flatten_length 16 _ forgedWidth, CollisionByteMessages.flatten_length 16 _ targetWidth, sameLength]
  change digest compress initial _ = digest compress initial _ at sameDigest
  let result := pack (target levels) (CollisionExpandableBridge.assemble stages.stages index bridge (target levels))
    (digest compress initial (target levels)) index stages.calls
    (CollisionExpandableBridge.search compress encode levels initial stages.state (target levels) (candidates states)).calls
  have returned : run compress encode first rounds levels states initial = .ok result := by
    simp only [run, built, found, finish, ite_eq_right distinct, byteLength, ne_eq,
      not_true_eq_false, sameDigest, result, ↓reduceIte]
  exact ⟨result, returned, run_sound compress encode first rounds levels states initial result returned⟩

theorem complete_work_bound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels states : Nat) (initial : State)
    (result : Result State) (returned : run compress encode first (rounds + 1) levels states initial = .ok result)
    (terminal : first * 2 ^ rounds ≤ states) :
    result.calls ≤ levels * (4 * states) + 2 ^ levels + 3 * (target levels).length + states + 1 := by
  cases built : CollisionExpandableController.build compress encode first (rounds + 1) levels 0 initial with
  | none => simp [run, built] at returned
  | some stages =>
      cases found : (CollisionExpandableBridge.search compress encode levels initial stages.state
          (target levels) (candidates states)).hit with
      | none => simp [run, built, found] at returned
      | some pair =>
          obtain ⟨data, correct⟩ := finish_facts compress initial (target levels) stages pair.1 pair.2 _ result
            (by simpa only [run, built, found] using returned)
          have stageBound := (CollisionExpandableController.build_sound compress encode injective
            first (rounds + 1) levels 0 initial stages built).2.2.2.2.1
          have crossBound := CollisionSearchSchedule.all_batches_within_four_maximum first rounds states terminal
          have bridgeBound := CollisionExpandableBridge.search_bound compress encode injective levels initial stages.state
            (target levels) (candidates states)
          have candidateCount : (candidates states).length = states + 1 :=
            CollisionCounterEncoding.candidates_count 112 states
          rw [candidateCount] at bridgeBound
          obtain ⟨sameLength, _⟩ := CollisionExpandableBridge.assembly_correct compress encode injective
            first (rounds + 1) levels 0 initial stages built (target levels) (candidates states) pair.1 pair.2 found
            (by rw [target_count]; omega) padding
          have dummy := CollisionConstructionCosts.exact_expandable_dummy_work levels
          have stages : stages.calls ≤ levels * (4 * states) + CollisionConstructionCosts.dummyBlocks levels :=
            stageBound.trans (Nat.add_le_add_right (Nat.mul_le_mul_left levels crossBound) _)
          have positiveTarget : 0 < (target levels).length := by rw [target_count]; exact Nat.two_pow_pos _
          rw [data]
          change _ + _ + _ + _ + _ ≤ _
          simp only [List.length_append, CollisionCascadePublic.padding_one_block, sameLength]
          omega

theorem one_level_always_exhausts (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds states : Nat) (initial : State) :
    run compress encode first rounds 1 states initial = .error .stages ∨
      run compress encode first rounds 1 states initial = .error .bridge := by
  cases built : CollisionExpandableController.build compress encode first rounds 1 0 initial with
  | none => exact Or.inl (by simp [run, built])
  | some stages =>
      have failed := (CollisionExpandableBridge.empty_targets_exhaust compress encode injective 1 initial stages.state
        (target 1) (candidates states) (by rw [target_count]; decide +kernel)).1
      exact Or.inr (by simp [run, built, failed])

theorem target_padding_field (levels : Nat) (bounded : levels ≤ 12) :
    Cryptopals.SRP.decodeInteger (CollisionCounterEncoding.fixedBytes 8 (128 * (target levels).length)) =
      128 * (target levels).length := by
  apply CollisionCounterEncoding.fixed_bytes_decode
  rw [target_count]
  have bound : 2 ^ levels ≤ 4096 := Nat.pow_le_pow_right (by decide) bounded
  omega

theorem no_result_iff (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels states : Nat) (initial : State) :
    (¬ ∃ result, run compress encode first rounds levels states initial = .ok result) ↔
      CollisionExpandableController.build compress encode first rounds levels 0 initial = none ∨
      ∃ stages, CollisionExpandableController.build compress encode first rounds levels 0 initial = some stages ∧
        (CollisionExpandableBridge.search compress encode levels initial stages.state
          (target levels) (candidates states)).hit = none := by
  constructor
  · intro absent
    cases built : CollisionExpandableController.build compress encode first rounds levels 0 initial with
    | none => exact Or.inl rfl
    | some stages =>
        cases found : (CollisionExpandableBridge.search compress encode levels initial stages.state
            (target levels) (candidates states)).hit with
        | none => exact Or.inr ⟨stages, rfl, found⟩
        | some pair =>
            obtain ⟨result, returned, _⟩ := run_returns_on_hit compress encode injective
              first rounds levels states initial stages built pair.1 pair.2 found
            exact False.elim (absent ⟨result, returned⟩)
  · rintro (failed | ⟨stages, built, failed⟩) ⟨result, returned⟩
    · simp [run, failed] at returned
    · simp [run, built, failed] at returned

theorem only_construction_or_bridge_failure (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels states : Nat) (initial : State)
    (failure : Failure) (failed : run compress encode first rounds levels states initial = .error failure) :
    failure = .stages ∨ failure = .bridge := by
  cases built : CollisionExpandableController.build compress encode first rounds levels 0 initial with
  | none => simp only [run, built, Except.error.injEq] at failed; exact Or.inl failed.symm
  | some stages =>
      cases found : (CollisionExpandableBridge.search compress encode levels initial stages.state
          (target levels) (candidates states)).hit with
      | none => simp only [run, built, found, Except.error.injEq] at failed; exact Or.inr failed.symm
      | some pair =>
          obtain ⟨result, returned, _⟩ := run_returns_on_hit compress encode injective
            first rounds levels states initial stages built pair.1 pair.2 found
          rw [returned] at failed
          cases failed

theorem total_on_intersections (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels states : Nat) (initial : State)
    (stageCoverage : ∀ remaining < levels, ∀ level, 0 ≤ level → level < levels →
      ∀ state, CollisionExpandableController.Intersection compress first rounds remaining level state)
    (bridgeCoverage : ∀ stages, CollisionExpandableController.build compress encode first rounds levels 0 initial = some stages →
      ∃ bridge ∈ candidates states, ∃ index, levels < index ∧ index < (target levels).length ∧
        compress stages.state bridge = Joux.iterate compress initial ((target levels).take index)) :
    ∃ result, run compress encode first rounds levels states initial = .ok result ∧ Correct compress initial result := by
  obtain ⟨stages, built, _⟩ := CollisionExpandableController.build_total_on_intersections compress encode injective
    first rounds levels 0 initial (by simpa only [Nat.zero_add] using stageCoverage)
  obtain ⟨pair, found⟩ := CollisionExpandableBridge.search_completes compress encode injective levels initial stages.state
    (target levels) (candidates states) (bridgeCoverage stages built)
  exact run_returns_on_hit compress encode injective first rounds levels states initial stages built pair.1 pair.2 found

omit [DecidableEq State] in
theorem well_sized_storage (stages : List (List Block × List Block)) (sized : ExpandableFull.wellSized stages) :
    ((stages.map fun stage => stage.1.length + stage.2.length).sum) + 1 = 2 * stages.length + 2 ^ stages.length := by
  induction stages with
  | nil => simp
  | cons stage rest ih =>
      obtain ⟨shortLength, longLength, restSized⟩ := sized
      have previous := ih restSized
      simp only [List.map_cons, List.sum_cons, List.length_cons, shortLength, longLength, Nat.pow_succ]
      omega

theorem generated_block_storage (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels : Nat) (initial : State)
    (stages : CollisionExpandableController.Report State)
    (built : CollisionExpandableController.build compress encode first rounds levels 0 initial = some stages) :
    ((stages.stages.map fun stage => stage.1.length + stage.2.length).sum) + 1 = 2 * levels + 2 ^ levels := by
  have valid := CollisionExpandableController.build_sound compress encode injective first rounds levels 0 initial stages built
  have storage := well_sized_storage stages.stages valid.2.2.1
  simpa only [valid.1] using storage

abbrev HashState := Byte × Byte

def manual (compress : HashState → Block → HashState) (levels : Nat) :=
  if 1 ≤ levels ∧ levels ≤ 12 then
    run compress CollisionCacheRepresentation.pairIndex 256 9 levels 65536 (0, 0)
  else .error .parameters

theorem manual_admission (compress : HashState → Block → HashState) (levels : Nat)
    (result : Result HashState) (returned : manual compress levels = .ok result) :
    (1 ≤ levels ∧ levels ≤ 12) ∧
      run compress CollisionCacheRepresentation.pairIndex 256 9 levels 65536 (0, 0) = .ok result := by
  by_cases valid : 1 ≤ levels ∧ levels ≤ 12
  · exact ⟨valid, by simpa only [manual, ite_eq_left valid] using returned⟩
  · simp [manual, valid] at returned

theorem manual_result_correct (compress : HashState → Block → HashState) (levels : Nat)
    (result : Result HashState) (returned : manual compress levels = .ok result) : Correct compress (0, 0) result :=
  run_sound compress CollisionCacheRepresentation.pairIndex 256 9 levels 65536 (0, 0) result
    (manual_admission compress levels result returned).2

theorem manual_complete_work (compress : HashState → Block → HashState) (levels : Nat)
    (result : Result HashState) (returned : manual compress levels = .ok result) :
    result.calls ≤ levels * 262144 + 4 * 2 ^ levels + 65537 := by
  have bound := complete_work_bound compress CollisionCacheRepresentation.pairIndex
    CollisionCacheRepresentation.pair_index_injective 256 8 levels 65536 (0, 0) result
    (manual_admission compress levels result returned).2 (by decide +kernel)
  rw [target_count] at bound
  rw [show (4 : Nat) * 65536 = 262144 by decide +kernel] at bound
  have collect : 2 ^ levels + 3 * 2 ^ levels = 4 * 2 ^ levels := by
    calc
      2 ^ levels + 3 * 2 ^ levels = 1 * 2 ^ levels + 3 * 2 ^ levels := by rw [Nat.one_mul]
      _ = (1 + 3) * 2 ^ levels := (Nat.add_mul 1 3 (2 ^ levels)).symm
      _ = 4 * 2 ^ levels := rfl
  calc
    result.calls ≤ levels * 262144 + 2 ^ levels + 3 * 2 ^ levels + 65536 + 1 := bound
    _ = levels * 262144 + (2 ^ levels + 3 * 2 ^ levels) + (65536 + 1) := by ac_rfl
    _ = levels * 262144 + 4 * 2 ^ levels + 65537 := by rw [collect]

theorem manual_one_level_exhausts (compress : HashState → Block → HashState) :
    manual compress 1 = .error .stages ∨ manual compress 1 = .error .bridge := by
  have valid : 1 ≤ (1 : Nat) ∧ (1 : Nat) ≤ 12 := by decide
  simpa only [manual, ite_eq_left valid] using
    one_level_always_exhausts compress CollisionCacheRepresentation.pairIndex
      CollisionCacheRepresentation.pair_index_injective 256 9 65536 (0, 0)

end Cryptopals.CollisionExpandablePublic
