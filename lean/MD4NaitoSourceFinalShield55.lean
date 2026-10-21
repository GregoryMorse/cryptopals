import MD4NaitoSourceC6Completion55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoSourceShield55

/-- Every source block reaches the exact checked a5–c6 construction with
    the 19-bit free-mask shields retained in the prepared final block. -/
theorem source_through_complete_c6_has_free_shields (initial : Block) :
    ∃ beforeB5 beforeA6 beforeD6 beforeC6 beforeHigh final : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial)
        beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 =
        some beforeC6 ∧
      Cryptopals.MD4C6Ordered55.runC6LowChecked beforeC6 =
        some beforeHigh ∧
      Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh =
        some final ∧
      freeShields final := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6, beforeHigh, final,
    ranB5, ranA6, ranD6, ranLow, ranHigh, _, _, _, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_complete_c6 initial
  have c5Shields : freeShields beforeB5 :=
    c5_stages_preserve_free_shields _ beforeB5 stages
      (source_before_c5_has_free_shields initial)
  have b5Shields : freeShields beforeA6 :=
    b5_checked_run_preserves_free_shields beforeB5 beforeA6 ranB5 c5Shields
  have a6Shields : freeShields beforeD6 :=
    a6_checked_run_preserves_free_shields beforeA6 beforeD6 ranA6 b5Shields
  have d6Shields : freeShields beforeC6 :=
    d6_checked_preserves_free_shields beforeD6 beforeC6 ranD6 a6Shields
  have lowShields : freeShields beforeHigh :=
    c6_low_run_preserves_free_shields beforeC6 beforeHigh ranLow d6Shields
  exact ⟨beforeB5, beforeA6, beforeD6, beforeC6, beforeHigh, final,
    stages, ranB5, ranA6, ranD6, ranLow, ranHigh,
    c6_high_checked_preserves_free_shields beforeHigh final ranHigh
      lowShields⟩

/-- The prepared block carrying the 124 proved path conditions is the very
    same source-ordered block carrying the free-mask shields. -/
theorem source_prepared_has_path_and_free_shields (initial : Block) :
    ∃ prepared : Block,
      (Cryptopals.MD4Path55.allConditions.take 124).all
        (Cryptopals.MD4Path55.holds prepared) = true ∧
      freeShields prepared := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6, beforeHigh, prepared,
    stages, ranB5, ranA6, ranD6, ranLow, ranHigh, shields⟩ :=
    source_through_complete_c6_has_free_shields initial
  obtain ⟨pathB5, pathA6, pathD6, pathC6, pathHigh, pathPrepared,
    pathStages, pathRanB5, pathRanA6, pathRanD6, pathRanLow,
    pathRanHigh, path⟩ :=
    Cryptopals.MD4PathBridge55.source_checked_chain_reaches_first_124_path_conditions
      initial
  have sameB5 := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 pathB5 stages pathStages
  subst pathB5
  have sameA6 : beforeA6 = pathA6 :=
    Option.some.inj (ranB5.symm.trans pathRanB5)
  subst pathA6
  have sameD6 : beforeD6 = pathD6 :=
    Option.some.inj (ranA6.symm.trans pathRanA6)
  subst pathD6
  have sameC6 : beforeC6 = pathC6 :=
    Option.some.inj (ranD6.symm.trans pathRanD6)
  subst pathC6
  have sameHigh : beforeHigh = pathHigh :=
    Option.some.inj (ranLow.symm.trans pathRanLow)
  subst pathHigh
  have samePrepared : prepared = pathPrepared :=
    Option.some.inj (ranHigh.symm.trans pathRanHigh)
  subst pathPrepared
  exact ⟨prepared, path, shields⟩

theorem source_trials_preserve_first_round_and_c6
    (initial : Block) (index : Nat) :
    ∃ prepared : Block,
      (Cryptopals.MD4Path55.allConditions.take 124).all
        (Cryptopals.MD4Path55.holds prepared) = true ∧
      Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4NaitoSearch55.trial prepared index) 16 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial prepared 16 ∧
      Cryptopals.MD4SecondRound55.secondPrefix
        (Cryptopals.MD4NaitoSearch55.trial prepared index) 7 =
        Cryptopals.MD4SecondRound55.secondPrefix prepared 7 := by
  obtain ⟨prepared, path, shields⟩ :=
    source_prepared_has_path_and_free_shields initial
  obtain ⟨sameFirst, sameSecond⟩ :=
    Cryptopals.MD4NaitoSearch55.trial_preserves_through_c6_of_free_shields
      prepared index shields.1 shields.2.1 shields.2.2
  exact ⟨prepared, path, sameFirst, sameSecond⟩

end Cryptopals.MD4NaitoSourceShield55
