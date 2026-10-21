import MD4B5FirstRoundBridge55

set_option autoImplicit false

namespace Cryptopals.MD4B5GuardTransport55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def allGuards (block : Block) : Prop :=
  Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block ∧
    Cryptopals.MD4B5M11Production55.m11Guards block ∧
    Cryptopals.MD4B5M10Correction55.m10Guards block

def allGuardsTrace (block : Block) : Prop :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 10
  let c3 := (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
  let b3 := (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
  let a4 := (firstRoundPrefix Cryptopals.MD4.initial block 13)[1]
  let d4 := (firstRoundPrefix Cryptopals.MD4.initial block 14)[1]
  (c3 &&& Cryptopals.MD4TargetBits55.bit 15 = 0 ∧
    prior[1] &&& Cryptopals.MD4TargetBits55.bit 15 =
      prior[2] &&& Cryptopals.MD4TargetBits55.bit 15 ∧
    b3 &&& Cryptopals.MD4TargetBits55.bit 15 =
      Cryptopals.MD4TargetBits55.bit 15 ∧
    a4 &&& Cryptopals.MD4TargetBits55.bit 15 =
      Cryptopals.MD4TargetBits55.bit 15) ∧
  (b3 &&& Cryptopals.MD4TargetBits55.bit 16 = 0 ∧
    c3 &&& Cryptopals.MD4TargetBits55.bit 16 =
      Cryptopals.MD4TargetBits55.bit 16 ∧
    prior[1] &&& Cryptopals.MD4TargetBits55.bit 16 = 0 ∧
    a4 &&& Cryptopals.MD4TargetBits55.bit 16 = 0 ∧
    d4 &&& Cryptopals.MD4TargetBits55.bit 16 =
      Cryptopals.MD4TargetBits55.bit 16) ∧
  (c3 &&& Cryptopals.MD4TargetBits55.bit 18 = 0 ∧
    prior[1] &&& Cryptopals.MD4TargetBits55.bit 18 =
      prior[2] &&& Cryptopals.MD4TargetBits55.bit 18 ∧
    b3 &&& Cryptopals.MD4TargetBits55.bit 18 =
      Cryptopals.MD4TargetBits55.bit 18 ∧
    a4 &&& Cryptopals.MD4TargetBits55.bit 18 =
      Cryptopals.MD4TargetBits55.bit 18)

theorem all_guards_iff_trace (block : Block) :
    allGuards block ↔ allGuardsTrace block := by
  unfold allGuards allGuardsTrace
    Cryptopals.MD4B5M10Bit28Correction55.m10Guards28
    Cryptopals.MD4B5M11Production55.m11Guards
    Cryptopals.MD4B5M10Correction55.m10Guards
  dsimp only
  rw [Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
    Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    Cryptopals.MD4B5FirstRoundBridge55.local_a4_trace,
    Cryptopals.MD4B5FirstRoundBridge55.local_d4_trace]
  rfl

theorem all_guards_of_same_trace (before after : Block)
    (sameD3 : (firstRoundPrefix Cryptopals.MD4.initial after 10)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 10)[1])
    (sameA3Bit15 : (firstRoundPrefix Cryptopals.MD4.initial after 10)[2] &&&
      Cryptopals.MD4TargetBits55.bit 15 =
      (firstRoundPrefix Cryptopals.MD4.initial before 10)[2] &&&
        Cryptopals.MD4TargetBits55.bit 15)
    (sameA3Bit18 : (firstRoundPrefix Cryptopals.MD4.initial after 10)[2] &&&
      Cryptopals.MD4TargetBits55.bit 18 =
      (firstRoundPrefix Cryptopals.MD4.initial before 10)[2] &&&
        Cryptopals.MD4TargetBits55.bit 18)
    (sameC3 : (firstRoundPrefix Cryptopals.MD4.initial after 11)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 11)[1])
    (sameB3 : (firstRoundPrefix Cryptopals.MD4.initial after 12)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 12)[1])
    (sameA4 : (firstRoundPrefix Cryptopals.MD4.initial after 13)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 13)[1])
    (sameD4 : (firstRoundPrefix Cryptopals.MD4.initial after 14)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 14)[1])
    (ready : allGuards before) : allGuards after := by
  apply (all_guards_iff_trace after).2
  have prior := (all_guards_iff_trace before).1 ready
  unfold allGuardsTrace at prior ⊢
  dsimp only at prior ⊢
  simpa only [sameD3, sameA3Bit15, sameA3Bit18,
    sameC3, sameB3, sameA4, sameD4] using prior

theorem source_all_guards (block : Block) :
    allGuards (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) := by
  exact ⟨Cryptopals.MD4B5FirstRoundBridge55.source_m10_guards28 block,
    Cryptopals.MD4B5FirstRoundBridge55.source_m11_guards block,
    Cryptopals.MD4B5FirstRoundBridge55.source_m10_guards block⟩

/-- All thirteen source checks for b5 depend only on the register state
    immediately before m10 and the unchanged m10–m13 words. This is the
    transport boundary for the preceding a5/d5/c5 repair stages. -/
theorem all_guards_of_same_prefix_and_words (before after : Block)
    (samePrefix : firstRoundPrefix Cryptopals.MD4.initial after 10 =
      firstRoundPrefix Cryptopals.MD4.initial before 10)
    (same10 : after[10] = before[10])
    (same11 : after[11] = before[11])
    (same12 : after[12] = before[12])
    (same13 : after[13] = before[13])
    (ready : allGuards before) : allGuards after := by
  rcases ready with ⟨g28, g29, g31⟩
  unfold allGuards
  constructor
  · unfold Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 at g28 ⊢
    simpa only [samePrefix, same10, same11, same12] using g28
  constructor
  · unfold Cryptopals.MD4B5M11Production55.m11Guards at g29 ⊢
    simpa only [samePrefix, same10, same11, same12, same13] using g29
  · unfold Cryptopals.MD4B5M10Correction55.m10Guards at g31 ⊢
    simpa only [samePrefix, same10, same11, same12] using g31

def sameB5Inputs (before after : Block) : Prop :=
  firstRoundPrefix Cryptopals.MD4.initial after 10 =
      firstRoundPrefix Cryptopals.MD4.initial before 10 ∧
    ∀ index : Fin 16, 10 ≤ index.val → after[index] = before[index]

theorem same_b5_inputs_refl (block : Block) : sameB5Inputs block block := by
  exact ⟨rfl, by intros; rfl⟩

theorem same_b5_inputs_trans (first middle last : Block)
    (one : sameB5Inputs first middle)
    (two : sameB5Inputs middle last) : sameB5Inputs first last := by
  exact ⟨two.1.trans one.1,
    fun index later => (two.2 index later).trans (one.2 index later)⟩

theorem all_guards_of_same_b5_inputs (before after : Block)
    (same : sameB5Inputs before after) (ready : allGuards before) :
    allGuards after := by
  exact all_guards_of_same_prefix_and_words before after same.1
    (same.2 ⟨10, by decide⟩ (by decide))
    (same.2 ⟨11, by decide⟩ (by decide))
    (same.2 ⟨12, by decide⟩ (by decide))
    (same.2 ⟨13, by decide⟩ (by decide)) ready

theorem a5_repair_preserves_b5_inputs (block : Block) (index : Nat) :
    sameB5Inputs block
      (Cryptopals.MD4A5Selector55.repairA5Step block index) := by
  constructor
  · simpa only [Cryptopals.MD4A5Selector55.repairA5Step] using
      Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
        Cryptopals.MD4.initial block
        (Cryptopals.MD4A5Selector55.signedA5M0 block index)
        10 (by decide)
  · intro word later
    simpa [Cryptopals.MD4A5Selector55.repairA5Step] using
      Cryptopals.MD4PrefixRepair55.repair_m0_keeps_later_words
        Cryptopals.MD4.initial block
        (Cryptopals.MD4A5Selector55.signedA5M0 block index)
        word (by omega)

theorem a5_if_needed_preserves_b5_inputs (block : Block) (index : Nat) :
    sameB5Inputs block
      (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index) := by
  unfold Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
  split_ifs
  · exact same_b5_inputs_refl block
  · exact a5_repair_preserves_b5_inputs block index

private theorem a5_fold_preserves_b5_inputs (edits : List Nat)
    (block : Block) :
    sameB5Inputs block
      (edits.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block) := by
  induction edits generalizing block with
  | nil => exact same_b5_inputs_refl block
  | cons index rest ih =>
      change sameB5Inputs block
        (rest.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
          (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index))
      exact same_b5_inputs_trans block _ _
        (a5_if_needed_preserves_b5_inputs block index) (ih _)

theorem a5_loop_preserves_b5_inputs (block : Block) :
    sameB5Inputs block (Cryptopals.MD4A5FullLoop55.runA5 block) := by
  exact a5_fold_preserves_b5_inputs _ block

theorem source_after_a5_all_guards (block : Block) :
    allGuards (Cryptopals.MD4A5FullLoop55.runA5
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block)) := by
  exact all_guards_of_same_b5_inputs _ _
    (a5_loop_preserves_b5_inputs _) (source_all_guards block)

theorem d5_high_repair_preserves_b5_inputs (block : Block) (index : Nat) :
    sameB5Inputs block
      (Cryptopals.MD4D5HighLoop55.repairHighStep block index) := by
  constructor
  · simpa only [Cryptopals.MD4D5HighLoop55.repairHighStep] using
      Cryptopals.MD4GeneralRepair55.modify_and_repair_preserves_later_first_round
        Cryptopals.MD4.initial block ⟨4, by decide⟩
        (Cryptopals.MD4D5HighLoop55.signedM4 block index)
        10 (by decide)
  · intro word later
    simpa [Cryptopals.MD4D5HighLoop55.repairHighStep] using
      Cryptopals.MD4GeneralRepair55.modify_and_repair_keeps_later_words
        Cryptopals.MD4.initial block ⟨4, by decide⟩
        (Cryptopals.MD4D5HighLoop55.signedM4 block index)
        word (by simpa using Nat.le_trans (by decide : 9 ≤ 10) later)

theorem d5_high_if_needed_preserves_b5_inputs (block : Block)
    (index : Nat) :
    sameB5Inputs block
      (Cryptopals.MD4D5HighLoop55.repairHighIfNeeded block index) := by
  unfold Cryptopals.MD4D5HighLoop55.repairHighIfNeeded
  split_ifs
  · exact same_b5_inputs_refl block
  · exact d5_high_repair_preserves_b5_inputs block index

private theorem d5_high_fold_preserves_b5_inputs (edits : List Nat)
    (block : Block) :
    sameB5Inputs block
      (edits.foldl Cryptopals.MD4D5HighLoop55.repairHighIfNeeded block) := by
  induction edits generalizing block with
  | nil => exact same_b5_inputs_refl block
  | cons index rest ih =>
      change sameB5Inputs block
        (rest.foldl Cryptopals.MD4D5HighLoop55.repairHighIfNeeded
          (Cryptopals.MD4D5HighLoop55.repairHighIfNeeded block index))
      exact same_b5_inputs_trans block _ _
        (d5_high_if_needed_preserves_b5_inputs block index) (ih _)

theorem d5_high_loop_preserves_b5_inputs (block : Block) :
    sameB5Inputs block (Cryptopals.MD4D5HighLoop55.runHighD5 block) := by
  exact d5_high_fold_preserves_b5_inputs _ block

theorem d5_bit18_correction_preserves_b5_inputs (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block) :
    sameB5Inputs block
      (Cryptopals.MD4D5M1Correction55.correction block) := by
  constructor
  · obtain ⟨c1, b1, a2, d2⟩ :=
      Cryptopals.MD4D5M1Correction55.selector_guards_imply_replayed
        block guards
    have rejoined := Cryptopals.MD4StateShift55.first_four_rejoin
      Cryptopals.MD4.initial
      (Cryptopals.MD4D5M1Correction55.correction block) block
      2 c1 b1 a2 d2
    simpa using Cryptopals.MD4StateShift55.first_round_rejoin_continues_from
      Cryptopals.MD4.initial
      (Cryptopals.MD4D5M1Correction55.correction block) block
      6 4 (by decide) rejoined
      (fun word later =>
        Cryptopals.MD4D5M1Correction55.correction_other_word
          block word (by omega))
  · intro word later
    simpa using Cryptopals.MD4D5M1Correction55.correction_other_word
      block word (by omega)

theorem d5_bit18_if_needed_preserves_b5_inputs (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block) :
    sameB5Inputs block
      (Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded block) := by
  unfold Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded
  split_ifs
  · exact same_b5_inputs_refl block
  · exact d5_bit18_correction_preserves_b5_inputs block guards

theorem d5_loop_preserves_b5_inputs (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block) :
    sameB5Inputs block
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) := by
  unfold Cryptopals.MD4D5HighLoop55.runCompleteD5
  exact same_b5_inputs_trans block _ _
    (d5_bit18_if_needed_preserves_b5_inputs block guards)
    (d5_high_loop_preserves_b5_inputs _)

theorem source_after_a5_d5_all_guards (block : Block) :
    allGuards (Cryptopals.MD4D5HighLoop55.runCompleteD5
      (Cryptopals.MD4A5FullLoop55.runA5
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block))) := by
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  have prepared : Cryptopals.MD4A5Selector55.preparedForD5 afterA5 :=
    Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared first
      (Cryptopals.MD4FirstMiddleTail55.full_first_round_guards block).1
  exact all_guards_of_same_b5_inputs afterA5 _
    (d5_loop_preserves_b5_inputs afterA5 prepared.1)
    (source_after_a5_all_guards block)

theorem c5_low_correction_preserves_b5_inputs (block : Block)
    (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    sameB5Inputs block
      (Cryptopals.MD4C5M6Fallback55.correction block bit) := by
  constructor
  · exact Cryptopals.MD4C5M6Fallback55.guarded_prefix10_rejoins
      block (Cryptopals.MD4C5M6Fallback55.correction block bit) bit
      (Cryptopals.MD4C5M6Fallback55.correction_prefix5 block bit).symm
      (Cryptopals.MD4C5M6Fallback55.correction_word5 block bit)
      (Cryptopals.MD4C5M6Fallback55.correction_word6 block bit)
      (Cryptopals.MD4C5M6Fallback55.correction_other_word
        block bit ⟨7, by decide⟩ (by decide))
      (Cryptopals.MD4C5M6Fallback55.correction_word8 block bit)
      (Cryptopals.MD4C5M6Fallback55.correction_word9 block bit)
      ready
  · intro word later
    simpa using Cryptopals.MD4C5M6Fallback55.correction_other_word
      block bit word (by omega)

theorem c5_checked25_preserves_b5_inputs (block after : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block =
      some after) : sameB5Inputs block after := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact same_b5_inputs_refl block
  · cases accepted
    exact c5_low_correction_preserves_b5_inputs block (9#5) ready

theorem c5_checked26_preserves_b5_inputs (block after : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block =
      some after) : sameB5Inputs block after := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact same_b5_inputs_refl block
  · cases accepted
    exact c5_low_correction_preserves_b5_inputs block (10#5) ready

theorem c5_accepted_low_stage_preserves_all_guards
    (block after25 after26 : Block)
    (ready : allGuards block)
    (first : Cryptopals.MD4C5LowLoop55.correct25Checked block =
      some after25)
    (second : Cryptopals.MD4C5LowLoop55.correct26Checked after25 =
      some after26) : allGuards after26 := by
  exact all_guards_of_same_b5_inputs block after26
    (same_b5_inputs_trans block after25 after26
      (c5_checked25_preserves_b5_inputs block after25 first)
      (c5_checked26_preserves_b5_inputs after25 after26 second)) ready

theorem m14_rewrite_preserves_all_guards (block : Block)
    (replacement : Word) (ready : allGuards block) :
    allGuards (rewriteWord block ⟨0, by decide⟩
      ⟨14, by decide⟩ replacement) := by
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨14, by decide⟩ replacement
  have hPrefix : firstRoundPrefix Cryptopals.MD4.initial changed 10 =
      firstRoundPrefix Cryptopals.MD4.initial block 10 := by
    exact prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _
      10 (by decide)
  have hWord (index : Fin 16) (earlier : index.val < 14) :
      changed[index] = block[index] := by
    simpa [changed] using rewrite_preserves_other_word block
      ⟨0, by decide⟩ ⟨14, by decide⟩ replacement index
      (by simp [Cryptopals.MD4.wordIndex]; omega)
  exact all_guards_of_same_prefix_and_words block changed hPrefix
    (hWord ⟨10, by decide⟩ (by decide))
    (hWord ⟨11, by decide⟩ (by decide))
    (hWord ⟨12, by decide⟩ (by decide))
    (hWord ⟨13, by decide⟩ (by decide)) ready

theorem c5_bit28_correction_preserves_all_guards (block : Block)
    (ready : allGuards block) :
    allGuards (Cryptopals.MD4C5Bit29Correction55.correction block) := by
  simpa only [Cryptopals.MD4C5Bit29Correction55.correction] using
    m14_rewrite_preserves_all_guards block
      (block[14] + ((1 : Word) <<< 8)) ready

theorem c5_bit31_correction_preserves_all_guards (block : Block)
    (ready : allGuards block) :
    allGuards (Cryptopals.MD4C5Bit32Correction55.table3Correction block) := by
  simpa only [Cryptopals.MD4C5Bit32Correction55.table3Correction] using
    m14_rewrite_preserves_all_guards block
      (block[14] + ((1 : Word) <<< 10)) ready

theorem c5_checked28_preserves_all_guards (block after : Block)
    (ready : allGuards block)
    (accepted : Cryptopals.MD4C5LowTo28.correct28Checked block =
      some after) : allGuards after := by
  unfold Cryptopals.MD4C5LowTo28.correct28Checked at accepted
  split_ifs at accepted with met prepared
  · cases accepted
    exact ready
  · cases accepted
    exact c5_bit28_correction_preserves_all_guards block ready

theorem c5_checked31_preserves_all_guards (block after : Block)
    (ready : allGuards block)
    (accepted : Cryptopals.MD4C5M14Tail55.correct31Checked block =
      some after) : allGuards after := by
  unfold Cryptopals.MD4C5M14Tail55.correct31Checked at accepted
  split_ifs at accepted with met prepared
  · cases accepted
    exact ready
  · cases accepted
    exact c5_bit31_correction_preserves_all_guards block ready

private theorem xor_preserves_mask (value delta mask : Word)
    (disjoint : mask &&& delta = 0) :
    (value ^^^ delta) &&& mask = value &&& mask := by
  rw [BitVec.and_comm (value ^^^ delta) mask,
    Cryptopals.MD4NaitoThird55.mask_and_xor_distrib,
    disjoint]
  simpa using BitVec.and_comm mask value

private theorem prior_a3_trace (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial block 10)[2] =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] := by
  have h := congrArg (fun state : Cryptopals.MD4.State => state[2])
    (Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
      Cryptopals.MD4.initial block 9)
  have shift (state : Cryptopals.MD4.State) (output : Word) :
      (Cryptopals.MD4StateShift55.shiftState state output)[2] = state[1] := by
    rfl
  simpa only [shift] using h

/-- The signed m8 edit changes a3 at bit 23 or 24. Both b5 selector
    bits of a3 stay unchanged. -/
theorem signed_m8_preserves_a3_selector_bit (block : Block)
    (bit : BitVec 5) (valid : bit = 20#5 ∨ bit = 21#5)
    (index : Nat) (selected : index = 15 ∨ index = 18) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4C5M8Correction55.corrected block bit) 9)[1] &&&
        Cryptopals.MD4TargetBits55.bit index =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] &&&
        Cryptopals.MD4TargetBits55.bit index := by
  rw [Cryptopals.MD4C5M8Correction55.corrected_a3_exact_bit]
  apply xor_preserves_mask
  rcases valid with rfl | rfl <;> rcases selected with rfl | rfl
  all_goals decide +kernel

theorem signed_m8_preserves_prior_a3_selector_bit (block : Block)
    (bit : BitVec 5) (valid : bit = 20#5 ∨ bit = 21#5)
    (index : Nat) (selected : index = 15 ∨ index = 18) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4C5M8Correction55.corrected block bit) 10)[2] &&&
        Cryptopals.MD4TargetBits55.bit index =
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[2] &&&
        Cryptopals.MD4TargetBits55.bit index := by
  rw [prior_a3_trace, prior_a3_trace]
  exact signed_m8_preserves_a3_selector_bit block bit valid index selected

/-- The exact m8/m9/m10/m11/m12 four-word repair replays d3 through a4,
    rejoins before d4, and changes neither a3 selector bit used by b5. -/
theorem signed_m8_preserves_all_guards (block : Block)
    (bit : BitVec 5) (valid : bit = 20#5 ∨ bit = 21#5)
    (ready : allGuards block) :
    allGuards (Cryptopals.MD4C5M8Correction55.corrected block bit) := by
  let newWord := Cryptopals.MD4C5M8Correction55.signedM8 block bit
  have replay (step : Fin 16)
      (within : 9 ≤ step.val ∧ step.val ≤ 12) :
      (firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4C5M8Correction55.corrected block bit)
        (step.val + 1))[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block
        (step.val + 1))[1] := by
    simpa only [Cryptopals.MD4C5M8Correction55.corrected] using
      Cryptopals.MD4GeneralRepair55.modify_and_repair_restores_next_four
        Cryptopals.MD4.initial block ⟨8, by decide⟩ newWord step
        (by simpa only using within)
  have sameD4 : (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4C5M8Correction55.corrected block bit) 14)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] := by
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4GeneralRepair55.modify_and_repair_preserves_later_first_round
        Cryptopals.MD4.initial block ⟨8, by decide⟩ newWord
        14 (by decide))
  exact all_guards_of_same_trace block _
    (replay ⟨9, by decide⟩ (by decide))
    (signed_m8_preserves_prior_a3_selector_bit block bit valid 15
      (Or.inl rfl))
    (signed_m8_preserves_prior_a3_selector_bit block bit valid 18
      (Or.inr rfl))
    (replay ⟨10, by decide⟩ (by decide))
    (replay ⟨11, by decide⟩ (by decide))
    (replay ⟨12, by decide⟩ (by decide))
    sameD4 ready

theorem c5_correct29_preserves_all_guards (block : Block)
    (ready : allGuards block) :
    allGuards (Cryptopals.MD4C5M8Loop55.correct29IfNeeded block) := by
  unfold Cryptopals.MD4C5M8Loop55.correct29IfNeeded
  split_ifs
  · exact ready
  · exact signed_m8_preserves_all_guards block (20#5) (Or.inl rfl) ready

theorem c5_correct30_preserves_all_guards (block : Block)
    (ready : allGuards block) :
    allGuards (Cryptopals.MD4C5M8Loop55.correct30IfNeeded block) := by
  unfold Cryptopals.MD4C5M8Loop55.correct30IfNeeded
  split_ifs
  · exact ready
  · exact signed_m8_preserves_all_guards block (21#5) (Or.inr rfl) ready

theorem c5_signed_tail_preserves_all_guards (block : Block)
    (ready : allGuards block) :
    allGuards (Cryptopals.MD4C5M8Loop55.runSignedM8Tail block) := by
  unfold Cryptopals.MD4C5M8Loop55.runSignedM8Tail
  exact c5_correct30_preserves_all_guards _
    (c5_correct29_preserves_all_guards block ready)

/-- Every accepted branch of the exact five-target c5 stage preserves all
    selector guards required by the following b5 source loop. -/
theorem c5_complete_stage_preserves_all_guards (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields31 : Cryptopals.MD4C5M14Tail55.selectorShields block)
    (readyB5 : allGuards block) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      allGuards final := by
  obtain ⟨after25, after26, after28, final,
      first, second, third, fourth,
      target25, target26, target28, target29, target31⟩ :=
    Cryptopals.MD4C5LowTo28.initially_ready_complete_c5_stage block
      ready25 ready26 ready28 shields31
  have afterLow : allGuards after26 :=
    c5_accepted_low_stage_preserves_all_guards block after25 after26
      readyB5 first second
  have after28Ready : allGuards after28 :=
    c5_checked28_preserves_all_guards after26 after28 afterLow third
  have afterTail : allGuards
      (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) :=
    c5_signed_tail_preserves_all_guards after28 after28Ready
  exact ⟨final, target25, target26, target28, target29, target31,
    c5_checked31_preserves_all_guards _ final afterTail fourth⟩

/-- The exact source-shaped first round, seven-position a5 loop, complete
    d5 loop, and five-target checked c5 stage jointly produce a block ready
    for every guarded production b5 correction. -/
theorem source_through_c5_has_b5_guards (block : Block) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      allGuards final := by
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5
  obtain ⟨d5Ready, low25, low26, firstCore⟩ :=
    Cryptopals.MD4FirstMiddleTail55.full_first_round_guards block
  have prepared : Cryptopals.MD4A5Selector55.preparedForD5 afterA5 :=
    Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared first d5Ready
  have postCore : Cryptopals.MD4FirstM14Guards55.selectorCore afterD5 :=
    Cryptopals.MD4FirstM14Guards55.d5_loop_preserves_selector_core
      afterA5 prepared.1
      (Cryptopals.MD4A5FullLoop55.run_a5_preserves_selector_core
        first firstCore)
  have a5Matches : Cryptopals.MD4C5Bit32Correction55.a5Word afterD5 &&&
      Cryptopals.MD4FirstM14Guards55.selectorMask =
      Cryptopals.MD4C5Bit32Correction55.b4Word afterD5 &&&
        Cryptopals.MD4FirstM14Guards55.selectorMask :=
    Cryptopals.MD4A5FullLoop55.d5_after_a5_matches_b4_selector
      first prepared.1
  obtain ⟨ready28, shields31⟩ :=
    Cryptopals.MD4FirstM14Guards55.m14_guards_of_selector_core
      afterD5 postCore a5Matches
  have lowAfter (bit : BitVec 5)
      (ready : Cryptopals.MD4C5LowLoop55.guards first bit) :
      Cryptopals.MD4C5LowLoop55.guards afterD5 bit :=
    Cryptopals.MD4C5LowTo28.complete_d5_preserves_low_guard
      afterA5 bit prepared.1
      (Cryptopals.MD4A5FullLoop55.run_a5_preserves_low_guard
        first bit ready)
  exact c5_complete_stage_preserves_all_guards afterD5
    (lowAfter (9#5) low25) (lowAfter (10#5) low26)
    ready28 shields31 (source_after_a5_d5_all_guards block)

end Cryptopals.MD4B5GuardTransport55
