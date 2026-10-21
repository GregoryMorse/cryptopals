import MD4PathBridge55
import MD4NaitoSearch55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoSourceShield55

open Cryptopals.MD4ModificationCore

abbrev Block := Vector (BitVec 32) 16

/-- The three sufficient conditions used by the exact 19-position Naito
    trial, expressed on the block handed to that trial. -/
def freeShields (block : Block) : Prop :=
  let mask := Cryptopals.MD4NaitoThird55.freeB3Mask
  mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] =
    mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[2] ∧
  mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = 0 ∧
  mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] = mask

/-- Equivalent form in the path checker's output-word numbering. It is
    stable even when a correction deliberately changes an earlier register. -/
def freeOutputShields (block : Block) : Prop :=
  let mask := Cryptopals.MD4NaitoThird55.freeB3Mask
  mask &&& Cryptopals.MD4Path55.stepWord block 10 =
    mask &&& Cryptopals.MD4Path55.stepWord block 9 ∧
  mask &&& Cryptopals.MD4Path55.stepWord block 12 = 0 ∧
  mask &&& Cryptopals.MD4Path55.stepWord block 13 = mask

theorem free_shields_iff_output_shields (block : Block) :
    freeShields block ↔ freeOutputShields block := by
  unfold freeShields freeOutputShields
  dsimp only
  rw [Cryptopals.MD4PathBridge55.path_step_is_first_round block 10
      (by decide),
    Cryptopals.MD4PathBridge55.path_step_is_first_round block 9
      (by decide),
    Cryptopals.MD4PathBridge55.path_step_is_first_round block 12
      (by decide),
    Cryptopals.MD4PathBridge55.path_step_is_first_round block 13
      (by decide)]
  have shift : (firstRoundPrefix Cryptopals.MD4.initial block 11)[2] =
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[1] := by
    rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift]
    simp [Cryptopals.MD4StateShift55.shiftState]
  rw [shift]

theorem free_shields_of_same_output_words (before after : Block)
    (same9 : Cryptopals.MD4Path55.stepWord after 9 =
      Cryptopals.MD4Path55.stepWord before 9)
    (same10 : Cryptopals.MD4Path55.stepWord after 10 =
      Cryptopals.MD4Path55.stepWord before 10)
    (same12 : Cryptopals.MD4Path55.stepWord after 12 =
      Cryptopals.MD4Path55.stepWord before 12)
    (same13 : Cryptopals.MD4Path55.stepWord after 13 =
      Cryptopals.MD4Path55.stepWord before 13)
    (shields : freeShields before) : freeShields after := by
  apply (free_shields_iff_output_shields after).2
  have prior := (free_shields_iff_output_shields before).1 shields
  unfold freeOutputShields at prior ⊢
  dsimp only at prior ⊢
  rw [same9, same10, same12, same13]
  exact prior

theorem free_shields_of_masked_c3_change (before after : Block)
    (same9 : Cryptopals.MD4Path55.stepWord after 9 =
      Cryptopals.MD4Path55.stepWord before 9)
    (maskedC3 : Cryptopals.MD4NaitoThird55.freeB3Mask &&&
        Cryptopals.MD4Path55.stepWord after 10 =
      Cryptopals.MD4NaitoThird55.freeB3Mask &&&
        Cryptopals.MD4Path55.stepWord before 10)
    (same12 : Cryptopals.MD4Path55.stepWord after 12 =
      Cryptopals.MD4Path55.stepWord before 12)
    (same13 : Cryptopals.MD4Path55.stepWord after 13 =
      Cryptopals.MD4Path55.stepWord before 13)
    (shields : freeShields before) : freeShields after := by
  apply (free_shields_iff_output_shields after).2
  have prior := (free_shields_iff_output_shields before).1 shields
  unfold freeOutputShields at prior ⊢
  dsimp only at prior ⊢
  rw [same9, maskedC3, same12, same13]
  exact prior

private theorem masked_xor_unchanged (word mask delta : BitVec 32)
    (disjoint : mask &&& delta = 0) :
    mask &&& (word ^^^ delta) = mask &&& word := by
  rw [Cryptopals.MD4NaitoThird55.mask_and_xor_distrib, disjoint]
  simp

theorem first_round_source_has_free_shields (initial : Block) :
    freeShields (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial) := by
  simpa only [freeShields, Cryptopals.MD4NaitoThird55.freeB3Mask,
    Cryptopals.MD4FirstMiddleTail55.shield,
    Cryptopals.MD4FirstM14Guards55.d4ForcedOnes] using
    Cryptopals.MD4FirstMiddleTail55.full_first_round_naito_free_shields initial

theorem run_a5_preserves_free_shields (block : Block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4A5FullLoop55.runA5 block) := by
  unfold freeShields at shields ⊢
  dsimp only at shields ⊢
  rw [Cryptopals.MD4PathBridge55.run_a5_preserves_first_round_suffix
      block 11 (by decide),
    Cryptopals.MD4PathBridge55.run_a5_preserves_first_round_suffix
      block 13 (by decide),
    Cryptopals.MD4PathBridge55.run_a5_preserves_first_round_suffix
      block 14 (by decide)]
  exact shields

theorem source_after_a5_has_free_shields (initial : Block) :
    freeShields (Cryptopals.MD4A5FullLoop55.runA5
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) :=
  run_a5_preserves_free_shields _ (first_round_source_has_free_shields initial)

/-- The free-bit shields mention the c3/d3, a4, and d4 registers.
    Replaying outputs 7 through 13 rejoins the state at steps 11, 13, and 14. -/
theorem free_shields_of_replayed_outputs (before after : Block)
    (replayed : ∀ step, 7 ≤ step → step ≤ 13 →
      (firstRoundPrefix Cryptopals.MD4.initial after (step + 1))[1] =
        (firstRoundPrefix Cryptopals.MD4.initial before (step + 1))[1])
    (shields : freeShields before) : freeShields after := by
  have same11 : firstRoundPrefix Cryptopals.MD4.initial after 11 =
      firstRoundPrefix Cryptopals.MD4.initial before 11 := by
    simpa only [Nat.reduceAdd] using
      Cryptopals.MD4StateShift55.first_four_rejoin
        Cryptopals.MD4.initial after before 7
        (replayed 7 (by decide) (by decide))
        (replayed 8 (by decide) (by decide))
        (replayed 9 (by decide) (by decide))
        (replayed 10 (by decide) (by decide))
  have same13 : firstRoundPrefix Cryptopals.MD4.initial after 13 =
      firstRoundPrefix Cryptopals.MD4.initial before 13 := by
    simpa only [Nat.reduceAdd] using
      Cryptopals.MD4StateShift55.first_four_rejoin
        Cryptopals.MD4.initial after before 9
        (replayed 9 (by decide) (by decide))
        (replayed 10 (by decide) (by decide))
        (replayed 11 (by decide) (by decide))
        (replayed 12 (by decide) (by decide))
  have same14 : firstRoundPrefix Cryptopals.MD4.initial after 14 =
      firstRoundPrefix Cryptopals.MD4.initial before 14 := by
    simpa only [Nat.reduceAdd] using
      Cryptopals.MD4StateShift55.first_four_rejoin
        Cryptopals.MD4.initial after before 10
        (replayed 10 (by decide) (by decide))
        (replayed 11 (by decide) (by decide))
        (replayed 12 (by decide) (by decide))
        (replayed 13 (by decide) (by decide))
  unfold freeShields at shields ⊢
  dsimp only at shields ⊢
  rw [same11, same13, same14]
  exact shields

theorem d5_special_preserves_free_shields (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4D5M1Correction55.correction block) := by
  apply free_shields_of_replayed_outputs block _ ?_ shields
  intro step lower upper
  simpa only using
    Cryptopals.MD4D5M1Correction55.correction_replays_other_first_round_outputs
      block guards ⟨step, by omega⟩ (by change step ≠ 1; omega)

theorem d5_special_if_needed_preserves_free_shields (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded block) := by
  by_cases met : Cryptopals.MD4D5HighLoop55.bit18TargetMet block
  · simpa [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded, met] using shields
  · simpa [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded, met] using
      d5_special_preserves_free_shields block guards shields

theorem d5_high_preserves_free_shields (block : Block) (index : Nat)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4D5HighLoop55.repairHighStep block index) := by
  apply free_shields_of_replayed_outputs block _ ?_ shields
  intro step lower upper
  simpa only using
    Cryptopals.MD4D5HighLoop55.repair_high_preserves_other_first_round_output
      block index ⟨step, by omega⟩ (by change step ≠ 4; omega)

theorem d5_high_if_needed_preserves_free_shields (block : Block)
    (index : Nat) (shields : freeShields block) :
    freeShields (Cryptopals.MD4D5HighLoop55.repairHighIfNeeded block index) := by
  by_cases met : Cryptopals.MD4D5HighLoop55.highTargetMet block index
  · simpa [Cryptopals.MD4D5HighLoop55.repairHighIfNeeded, met] using shields
  · simpa [Cryptopals.MD4D5HighLoop55.repairHighIfNeeded, met] using
      d5_high_preserves_free_shields block index shields

theorem d5_high_loop_preserves_free_shields (block : Block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4D5HighLoop55.runHighD5 block) := by
  simp only [Cryptopals.MD4D5HighLoop55.runHighD5,
    List.foldl_cons, List.foldl_nil]
  exact d5_high_if_needed_preserves_free_shields _ 31
    (d5_high_if_needed_preserves_free_shields _ 28
      (d5_high_if_needed_preserves_free_shields _ 26
        (d5_high_if_needed_preserves_free_shields block 25 shields)))

theorem complete_d5_preserves_free_shields (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) := by
  exact d5_high_loop_preserves_free_shields _
    (d5_special_if_needed_preserves_free_shields block guards shields)

theorem source_before_c5_has_free_shields (initial : Block) :
    freeShields (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) := by
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  have prepared := Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared first
    (Cryptopals.MD4FirstMiddleTail55.full_first_round_guards initial).1
  exact complete_d5_preserves_free_shields afterA5 prepared.1
    (source_after_a5_has_free_shields initial)

theorem c5_low_correction_preserves_free_shields (block : Block)
    (bit : BitVec 5) (guards : Cryptopals.MD4C5LowLoop55.guards block bit)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4C5M6Fallback55.correction block bit) := by
  apply free_shields_of_replayed_outputs block _ ?_ shields
  intro step lower upper
  simpa only using
    Cryptopals.MD4C5M6Fallback55.correction_replays_other_first_round_outputs
      block bit guards ⟨step, by omega⟩ (by change step ≠ 5; omega)

theorem c5_checked25_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block = some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact shields
  · cases accepted
    exact c5_low_correction_preserves_free_shields block (9#5) guards shields

theorem c5_checked26_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block = some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact shields
  · cases accepted
    exact c5_low_correction_preserves_free_shields block (10#5) guards shields

theorem c5_checked_low_preserves_free_shields
    (block after25 after26 : Block)
    (first : Cryptopals.MD4C5LowLoop55.correct25Checked block = some after25)
    (second : Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26)
    (shields : freeShields block) : freeShields after26 :=
  c5_checked26_preserves_free_shields after25 after26 second
    (c5_checked25_preserves_free_shields block after25 first shields)

theorem c5_signed_m8_preserves_free_shields (block : Block)
    (bit : BitVec 5) (shields : freeShields block) :
    freeShields (Cryptopals.MD4C5M8Correction55.corrected block bit) := by
  have same (step : Nat) (lower : 9 ≤ step) (upper : step ≤ 13) :
      Cryptopals.MD4Path55.stepWord
          (Cryptopals.MD4C5M8Correction55.corrected block bit) step =
        Cryptopals.MD4Path55.stepWord block step := by
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ step
        (by omega),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ step
        (by omega)]
    simpa only using
      Cryptopals.MD4C5M8Correction55.corrected_replays_other_first_round_output
        block bit ⟨step, by omega⟩ (by change step ≠ 8; omega)
  exact free_shields_of_same_output_words block _
    (same 9 (by decide) (by decide))
    (same 10 (by decide) (by decide))
    (same 12 (by decide) (by decide))
    (same 13 (by decide) (by decide)) shields

theorem c5_signed_tail_preserves_free_shields (block : Block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4C5M8Loop55.runSignedM8Tail block) := by
  let after29 := Cryptopals.MD4C5M8Loop55.correct29IfNeeded block
  have first : freeShields after29 := by
    by_cases met : Cryptopals.MD4C5M8Loop55.bit29Met block
    · simpa only [after29, Cryptopals.MD4C5M8Loop55.correct29IfNeeded,
        met, ↓reduceIte] using shields
    · simpa only [after29, Cryptopals.MD4C5M8Loop55.correct29IfNeeded,
        met, Bool.false_eq_true, ↓reduceIte] using
        c5_signed_m8_preserves_free_shields block (20 : BitVec 5) shields
  have second : freeShields
      (Cryptopals.MD4C5M8Loop55.correct30IfNeeded after29) := by
    by_cases met : Cryptopals.MD4C5M8Loop55.bit30Set after29
    · simpa only [Cryptopals.MD4C5M8Loop55.correct30IfNeeded,
        met, ↓reduceIte] using first
    · simpa only [Cryptopals.MD4C5M8Loop55.correct30IfNeeded,
        met, Bool.false_eq_true, ↓reduceIte] using
        c5_signed_m8_preserves_free_shields after29 (21 : BitVec 5) first
  simpa only [Cryptopals.MD4C5M8Loop55.runSignedM8Tail] using second

/-- Both m14 c5 corrections act after the d4 output; neither changes a
    first-round output used by the Naito free-bit shields. -/
theorem m14_rewrite_preserves_free_shields (block : Block)
    (word : BitVec 32) (shields : freeShields block) :
    freeShields (rewriteWord block ⟨0, by decide⟩ ⟨14, by decide⟩ word) := by
  have same (step : Nat) (upper : step ≤ 13) :
      Cryptopals.MD4Path55.stepWord
          (rewriteWord block ⟨0, by decide⟩ ⟨14, by decide⟩ word) step =
        Cryptopals.MD4Path55.stepWord block step := by
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ step
        (by omega),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ step
        (by omega)]
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (prefix_rewrite_preserves_before Cryptopals.MD4.initial block
        ⟨14, by decide⟩ word (step + 1)
        (by simpa using (show step + 1 ≤ 14 by omega)))
  exact free_shields_of_same_output_words block _
    (same 9 (by decide)) (same 10 (by decide))
    (same 12 (by decide)) (same 13 (by decide)) shields

theorem c5_checked28_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4C5LowTo28.correct28Checked block = some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4C5LowTo28.correct28Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact shields
  · cases accepted
    simpa only [Cryptopals.MD4C5Bit29Correction55.correction] using
      m14_rewrite_preserves_free_shields block
        (block[14] + ((1 : BitVec 32) <<< 8)) shields

theorem c5_checked31_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4C5M14Tail55.correct31Checked block = some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4C5M14Tail55.correct31Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact shields
  · cases accepted
    simpa only [Cryptopals.MD4C5Bit32Correction55.table3Correction] using
      m14_rewrite_preserves_free_shields block
        (block[14] + ((1 : BitVec 32) <<< 10)) shields

theorem c5_stages_preserve_free_shields (block final : Block)
    (stages : Cryptopals.MD4C6ShieldSource55.c5Stages block final)
    (shields : freeShields block) : freeShields final := by
  obtain ⟨after25, after26, after28, first, second, third, fourth⟩ := stages
  have after26Ready := c5_checked_low_preserves_free_shields
    block after25 after26 first second shields
  have after28Ready := c5_checked28_preserves_free_shields
    after26 after28 third after26Ready
  have afterM8Ready := c5_signed_tail_preserves_free_shields
    after28 after28Ready
  exact c5_checked31_preserves_free_shields _ final fourth afterM8Ready

theorem source_reaches_c5_with_free_shields (initial : Block) :
    ∃ final : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) final ∧
      freeShields final := by
  obtain ⟨final, _, _, _, _, _, _, _, _, _, _, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_next_shields initial
  exact ⟨final, stages, c5_stages_preserve_free_shields _ final stages
    (source_before_c5_has_free_shields initial)⟩

theorem b5_bit28_preserves_free_shields (block : Block)
    (guards : Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) := by
  let after := Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block
  have same9 : Cryptopals.MD4Path55.stepWord after 9 =
      Cryptopals.MD4Path55.stepWord block 9 := by
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 9 (by decide),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ 9 (by decide)]
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_preserves_prefix10
        block)
  have c3Zero :
      (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] &&&
        Cryptopals.MD4B5M10Bit28Correction55.mask15 = 0 := by
    have h := guards.1
    rw [Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace] at h
    exact h
  have c3Mask : Cryptopals.MD4NaitoThird55.freeB3Mask &&&
        Cryptopals.MD4Path55.stepWord after 10 =
      Cryptopals.MD4NaitoThird55.freeB3Mask &&&
        Cryptopals.MD4Path55.stepWord block 10 := by
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 10
        (by decide),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ 10
        (by decide),
      Cryptopals.MD4B5Ordered55.correction28_c3_trace block guards,
      Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ c3Zero]
    exact masked_xor_unchanged _ _ _ (by decide)
  have rejoined :=
    Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_rejoins_first_round
      block guards
  exact free_shields_of_masked_c3_change block after same9 c3Mask
    (Cryptopals.MD4PathBridge55.rejoined_first_round_preserves_last_four_steps
      block after rejoined 12 (by decide))
    (Cryptopals.MD4PathBridge55.rejoined_first_round_preserves_last_four_steps
      block after rejoined 13 (by decide)) shields

theorem b5_bit29_preserves_free_shields (block : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4B5M11Production55.m11Correction block) := by
  let after := Cryptopals.MD4B5M11Production55.m11Correction block
  have same9 : Cryptopals.MD4Path55.stepWord after 9 =
      Cryptopals.MD4Path55.stepWord block 9 := by
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 9 (by decide),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ 9 (by decide)]
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4B5M11Production55.m11_correction_preserves_prefix10 block)
  have same10 : Cryptopals.MD4Path55.stepWord after 10 =
      Cryptopals.MD4Path55.stepWord block 10 := by
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 10
        (by decide),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ 10
        (by decide)]
    exact Cryptopals.MD4B5Ordered55.correction29_c3_trace block
  have rejoined :=
    Cryptopals.MD4B5M11Production55.m11_correction_rejoins_first_round
      block guards
  exact free_shields_of_same_output_words block after same9 same10
    (Cryptopals.MD4PathBridge55.rejoined_first_round_preserves_last_four_steps
      block after rejoined 12 (by decide))
    (Cryptopals.MD4PathBridge55.rejoined_first_round_preserves_last_four_steps
      block after rejoined 13 (by decide)) shields

theorem b5_bit31_preserves_free_shields (block : Block)
    (guards : Cryptopals.MD4B5M10Correction55.m10Guards block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4B5M10Correction55.m10Correction block) := by
  let after := Cryptopals.MD4B5M10Correction55.m10Correction block
  have same9 : Cryptopals.MD4Path55.stepWord after 9 =
      Cryptopals.MD4Path55.stepWord block 9 := by
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 9 (by decide),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ 9 (by decide)]
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4B5M10Correction55.m10_correction_preserves_prefix10 block)
  have c3Zero :
      (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] &&&
        Cryptopals.MD4B5BitCorrection55.mask18 = 0 := by
    have h := guards.1
    rw [Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace] at h
    exact h
  have c3Mask : Cryptopals.MD4NaitoThird55.freeB3Mask &&&
        Cryptopals.MD4Path55.stepWord after 10 =
      Cryptopals.MD4NaitoThird55.freeB3Mask &&&
        Cryptopals.MD4Path55.stepWord block 10 := by
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 10
        (by decide),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ 10
        (by decide),
      Cryptopals.MD4PathBridge55.b5_high_c3_trace block guards,
      Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ c3Zero]
    exact masked_xor_unchanged _ _ _ (by decide)
  have rejoined :=
    Cryptopals.MD4B5M10Correction55.m10_correction_rejoins_first_round
      block guards
  exact free_shields_of_masked_c3_change block after same9 c3Mask
    (Cryptopals.MD4PathBridge55.rejoined_first_round_preserves_last_four_steps
      block after rejoined 12 (by decide))
    (Cryptopals.MD4PathBridge55.rejoined_first_round_preserves_last_four_steps
      block after rejoined 13 (by decide)) shields

theorem source_after_a5_trials_preserve_through_c6
    (initial : Block) (index : Nat) :
    let block := Cryptopals.MD4A5FullLoop55.runA5
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)
    firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4NaitoSearch55.trial block index) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 ∧
    Cryptopals.MD4SecondRound55.secondPrefix
        (Cryptopals.MD4NaitoSearch55.trial block index) 7 =
      Cryptopals.MD4SecondRound55.secondPrefix block 7 := by
  exact Cryptopals.MD4NaitoSearch55.trial_preserves_through_c6_of_free_shields
    _ index (source_after_a5_has_free_shields initial).1
    (source_after_a5_has_free_shields initial).2.1
    (source_after_a5_has_free_shields initial).2.2

end Cryptopals.MD4NaitoSourceShield55
