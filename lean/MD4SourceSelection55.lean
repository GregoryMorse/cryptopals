import MD4C6ShieldSource55
import MD4NaitoSearch55
import MD4PathBridge55

set_option autoImplicit false

namespace Cryptopals.MD4SourceSelection55

abbrev Block := Vector (BitVec 32) 16

/-- The same block output by the checked source-order c6 chain is passed to
    the Naito early/fallback selector. This theorem deliberately makes no
    assertion that the selector succeeds for every initial block. -/
theorem source_to_checked_selection (initial : Block) :
    ∃ beforeB5 beforeA6 beforeD6 beforeC6 beforeHigh prepared,
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some beforeC6 ∧
      Cryptopals.MD4C6Ordered55.runC6LowChecked beforeC6 = some beforeHigh ∧
      Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh =
        some prepared ∧
      Cryptopals.MD4C6Ordered55.allC6LowTargets prepared ∧
      Cryptopals.MD4C6Ordered55.c6BitMet prepared (31#5) false ∧
      Cryptopals.MD4Path55.holds prepared ⟨22, 28, true, 21, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds prepared ⟨22, 29, false, 21, 29⟩ = true ∧
      Cryptopals.MD4Path55.holds prepared ⟨22, 31, false, 21, 31⟩ = true ∧
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) beforeB5 ∧
      ∀ index candidate,
        Cryptopals.MD4NaitoSearch55.checkedSelection prepared =
          some (index, candidate) ↔
        Cryptopals.MD4NaitoSearch55.selectCandidate prepared =
          some (index, candidate) ∧
        Cryptopals.MD4NaitoSearch55.acceptedPair candidate := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6, beforeHigh,
      prepared, ranB5, ranA6, ranD6, ranLow, ranHigh, lowTargets,
      highTarget, _, c5Stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_complete_c6 initial
  obtain ⟨path28, path29, path31⟩ :=
    Cryptopals.MD4PathBridge55.c6_targets_are_path_conditions
      prepared lowTargets highTarget
  exact ⟨beforeB5, beforeA6, beforeD6, beforeC6, beforeHigh,
    prepared, ranB5, ranA6, ranD6, ranLow, ranHigh, lowTargets,
    highTarget, path28, path29, path31, c5Stages, fun index candidate =>
      Cryptopals.MD4NaitoSearch55.checked_selection_iff_selected_and_verified
        prepared index candidate⟩

/-- The block handed to the modeled Naito selector is the same checked
    source-order block certified for the first 124 path conditions. -/
theorem source_to_checked_selection_with_first_124 (initial : Block) :
    ∃ prepared : Block,
      (Cryptopals.MD4Path55.allConditions.take 124).all
        (Cryptopals.MD4Path55.holds prepared) = true ∧
      ∀ index candidate,
        Cryptopals.MD4NaitoSearch55.checkedSelection prepared =
            some (index, candidate) ↔
          Cryptopals.MD4NaitoSearch55.selectCandidate prepared =
            some (index, candidate) ∧
          Cryptopals.MD4NaitoSearch55.acceptedPair candidate := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6, beforeHigh, prepared,
    stages, ranB5, ranA6, ranD6, ranLow, ranHigh, first124⟩ :=
    Cryptopals.MD4PathBridge55.source_checked_chain_reaches_first_124_path_conditions
      initial
  obtain ⟨sourceB5, sourceA6, sourceD6, sourceC6, sourceHigh, sourcePrepared,
    sourceRanB5, sourceRanA6, sourceRanD6, sourceRanLow, sourceRanHigh,
    _, _, _, _, _, sourceStages, _⟩ := source_to_checked_selection initial
  have sameB5 := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 sourceB5 stages sourceStages
  subst sourceB5
  have sameA6 : beforeA6 = sourceA6 :=
    Option.some.inj (ranB5.symm.trans sourceRanB5)
  subst sourceA6
  have sameD6 : beforeD6 = sourceD6 :=
    Option.some.inj (ranA6.symm.trans sourceRanA6)
  subst sourceD6
  have sameC6 : beforeC6 = sourceC6 :=
    Option.some.inj (ranD6.symm.trans sourceRanD6)
  subst sourceC6
  have sameHigh : beforeHigh = sourceHigh :=
    Option.some.inj (ranLow.symm.trans sourceRanLow)
  subst sourceHigh
  have samePrepared : prepared = sourcePrepared :=
    Option.some.inj (ranHigh.symm.trans sourceRanHigh)
  subst sourcePrepared
  exact ⟨prepared, first124, fun index candidate =>
    Cryptopals.MD4NaitoSearch55.checked_selection_iff_selected_and_verified
      prepared index candidate⟩

end Cryptopals.MD4SourceSelection55
