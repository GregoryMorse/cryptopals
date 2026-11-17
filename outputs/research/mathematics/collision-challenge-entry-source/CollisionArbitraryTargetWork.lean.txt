import CollisionArbitraryTarget

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionArbitraryTargetWork
open CollisionJouxController CollisionArbitraryTarget

/-- Charge both target passes: occupied-state budget preparation and the
bridge search cache. Sharing these passes can only lower the bound. -/
def queries (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (original : List Block) : Nat :=
  let built := build population compress levels initial
  match built.outcome with
  | none => built.calls
  | some report =>
      let bridge := CollisionExpandableBridge.search compress Fin.val levels initial report.state original
        (candidates population compress levels initial original)
      built.calls + 2 * (original.length - 1) + bridge.calls +
        match bridge.hit with
        | none => 0
        | some (index, block) =>
            let forged := CollisionExpandableBridge.assemble report.stages index block original
            (original ++ CollisionExpandablePublic.padding original.length).length +
              (forged ++ CollisionExpandablePublic.padding forged.length).length

theorem full_query_bound (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (levels : Nat)
    (atLeastTwo : 2 ≤ levels) (bounded : levels ≤ 12) (initial : Fin population)
    (original : List Block) (size : original.length = 2 ^ levels) :
    queries population compress levels initial original ≤
      levels * (23 * (4 * population)) + 5 * 2 ^ levels + population * 138 := by
  have buildBound := CollisionRetryExpandable.source_build_work population sourceSize 23 compress 16 144 levels 0 0 initial
  change (build population compress levels initial).calls ≤
    levels * (23 * (4 * population)) + CollisionConstructionCosts.dummyBlocks levels at buildBound
  have dummy := CollisionConstructionCosts.exact_expandable_dummy_work levels
  have guarantees := candidate_guarantees population sourceSize compress levels atLeastTwo bounded initial original size
  have countBound : (candidates population compress levels initial original).length ≤ population * 138 := by
    rw [guarantees.1]
    exact CollisionBridgeProbability.trials_cap population _
      (target_positive population compress levels atLeastTwo initial original size)
  cases built : (build population compress levels initial).outcome with
  | none => simp only [queries, built]; omega
  | some report =>
      have bridgeBound := CollisionExpandableBridge.search_bound compress Fin.val Fin.val_injective levels initial report.state
        original (candidates population compress levels initial original)
      cases hit : (CollisionExpandableBridge.search compress Fin.val levels initial report.state original
          (candidates population compress levels initial original)).hit with
      | none => simp only [queries, built, hit]; omega
      | some pair =>
          have actualBuilt : (CollisionRetryExpandable.build compress
              (CollisionRetryDiamond.scopedChoice population 23 compress 16 144) levels 0 0 initial).outcome = some report := built
          obtain ⟨sameLength, _⟩ := CollisionRetryExpandable.assembly_correct compress _
            (CollisionRetryDiamond.scoped_choice_sound population 23 compress 16 144) Fin.val Fin.val_injective
            levels 0 0 initial report actualBuilt original _ pair.1 pair.2 hit (by omega) CollisionExpandablePublic.padding
          simp only [queries, built, hit, List.length_append, CollisionCascadePublic.padding_one_block, sameLength]
          omega

end Cryptopals.CollisionArbitraryTargetWork
