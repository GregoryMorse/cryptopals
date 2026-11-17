import CollisionCascadeTree
import CollisionCascadePublic
import CollisionDynamicHerding

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionChallengeEntry
open CollisionJouxController

/-- Complete row-52 independent-scoring output, with the constructed
multicollision cardinality and distinct equal-length bytes retained. -/
theorem complete52 (f : CollisionCascadePublic.Small → Block → CollisionCascadePublic.Small)
    (g : CollisionCascadePublic.Large → Block → CollisionCascadePublic.Large)
    (initialF : CollisionCascadePublic.Small) (initialG : CollisionCascadePublic.Large) :
    ∃ report, CollisionCascadePublic.solve f g initialF initialG = some report ∧
      report.left.flatten ≠ report.right.flatten ∧
      (CollisionCascadeController.digest f initialF CollisionCascadePublic.padding report.left,
        CollisionCascadeController.digest g initialG CollisionCascadePublic.padding report.left) =
      (CollisionCascadeController.digest f initialF CollisionCascadePublic.padding report.right,
        CollisionCascadeController.digest g initialG CollisionCascadePublic.padding report.right) ∧
      ((CollisionByteMessages.materialize report.construction.pairs).map List.flatten).length =
        2 ^ report.construction.pairs.length ∧
      ((CollisionByteMessages.materialize report.construction.pairs).map List.flatten).Nodup ∧
      (∀ message ∈ (CollisionByteMessages.materialize report.construction.pairs).map List.flatten,
        message.length = 16 * report.construction.pairs.length) ∧
      0 < report.construction.pairs.length ∧ report.construction.pairs.length ≤ 17 := by
  obtain ⟨report, returned, _, lower, upper⟩ := CollisionCascadePublic.source_controller_total f g initialF initialG
  obtain ⟨distinct, digests⟩ := CollisionCascadePublic.source_combined_collision f g initialF initialG report returned
  obtain ⟨count, unique, width⟩ := CollisionCascadePublic.source_materialized_messages f g initialF initialG report returned
  exact ⟨report, returned, distinct, digests, count, unique, width, lower, upper⟩

/-- Complete compression-call accounting for the actual retry-based row-53
route. Even a failed build, an exhausted bridge, or a final guard consumes
the calls it performed. Candidate preparation has a separate unit. -/
def queries53 (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) : Nat :=
  let built := CollisionRetryExpandable.build compress
    (CollisionRetryDiamond.scopedChoice population 23 compress 16 144) levels 0 0 initial
  match built.outcome with
  | none => built.calls
  | some report =>
      let original := CollisionExpandablePublic.target levels
      let bridge := CollisionExpandableBridge.search compress Fin.val levels initial report.state original
        (CollisionReliabilityPublic.expandableCandidates population compress levels initial)
      built.calls + 2 * (original.length - 1) + bridge.calls +
        match bridge.hit with
        | none => 0
        | some (index, block) =>
            let forged := CollisionExpandableBridge.assemble report.stages index block original
            (original ++ CollisionExpandablePublic.padding original.length).length +
              (forged ++ CollisionExpandablePublic.padding forged.length).length

theorem complete53_work (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (levels : Nat) (atLeastTwo : 2 ≤ levels)
    (initial : Fin population) :
    queries53 population compress levels initial ≤
      levels * (23 * (4 * population)) + 5 * 2 ^ levels + population * 138 := by
  have buildBound := CollisionRetryExpandable.source_build_work population sourceSize 23 compress 16 144 levels 0 0 initial
  have dummy := CollisionConstructionCosts.exact_expandable_dummy_work levels
  cases built : (CollisionRetryExpandable.build compress
      (CollisionRetryDiamond.scopedChoice population 23 compress 16 144) levels 0 0 initial).outcome with
  | none => simp only [queries53, built]; omega
  | some report =>
      let candidates := CollisionReliabilityPublic.expandableCandidates population compress levels initial
      have bridgeBound := CollisionExpandableBridge.search_bound compress Fin.val Fin.val_injective levels initial report.state
        (CollisionExpandablePublic.target levels) candidates
      have candidateCount : candidates.length ≤ population * 138 := by
        change (CollisionBridgeProbability.candidates population _).length ≤ _
        rw [(CollisionBridgeProbability.candidates_properties population _).1]
        exact CollisionBridgeProbability.trials_cap population _
          (CollisionBridgeProbability.source_target_positive population compress levels (by omega) initial)
      cases hit : (CollisionExpandableBridge.search compress Fin.val levels initial report.state
          (CollisionExpandablePublic.target levels) candidates).hit with
      | none =>
          dsimp only [candidates] at hit bridgeBound candidateCount
          simp only [queries53, built, hit, CollisionExpandablePublic.target_count]
          omega
      | some pair =>
          obtain ⟨sameLength, _⟩ := CollisionRetryExpandable.assembly_correct compress
            (CollisionRetryDiamond.scopedChoice population 23 compress 16 144)
            (CollisionRetryDiamond.scoped_choice_sound population 23 compress 16 144)
            Fin.val Fin.val_injective levels 0 0 initial report built
            (CollisionExpandablePublic.target levels) candidates pair.1 pair.2 hit
            (by rw [CollisionExpandablePublic.target_count]; omega) CollisionExpandablePublic.padding
          dsimp only [candidates] at hit bridgeBound candidateCount
          simp only [queries53, built, hit, List.length_append, CollisionCascadePublic.padding_one_block, sameLength,
            CollisionExpandablePublic.target_count]
          omega

theorem complete53_length (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (result : CollisionExpandablePublic.Result (Fin population))
    (returned : CollisionReliabilityPublic.expandableRun population compress levels initial = some result) :
    result.original = CollisionExpandablePublic.target levels ∧
    result.forged.flatten.length = 16 * 2 ^ levels ∧
    result.forged.flatten ≠ result.original.flatten ∧
    CollisionExpandablePublic.digest compress initial result.forged =
      CollisionExpandablePublic.digest compress initial result.original := by
  obtain ⟨original, distinct, length, forged, target⟩ :=
    CollisionReliabilityPublic.expandable_run_correct population compress levels initial result returned
  refine ⟨original, ?_, distinct, forged.trans target.symm⟩
  have width : CollisionByteMessages.UniformWidth 16 (CollisionExpandablePublic.target levels) :=
    CollisionExpandableController.counters_width 96 (2 ^ levels)
  rw [length, original, CollisionByteMessages.flatten_length 16 _ width, CollisionExpandablePublic.target_count]
  omega

end Cryptopals.CollisionChallengeEntry
