import MD4D6ShieldTransport55

set_option autoImplicit false

namespace Cryptopals.MD4D6C5Shield55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4GeneralRepair55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def b2Word (block : Block) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 8)[1]

theorem b2_of_prefix10 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial block 10)[3] =
      b2Word block := by
  have shift3 (state : Cryptopals.MD4.State) (output : Word) :
      (Cryptopals.MD4StateShift55.shiftState state output)[3] = state[2] := by
    rfl
  have shift2 (state : Cryptopals.MD4.State) (output : Word) :
      (Cryptopals.MD4StateShift55.shiftState state output)[2] = state[1] := by
    rfl
  calc
    (firstRoundPrefix Cryptopals.MD4.initial block 10)[3] =
        (firstRoundPrefix Cryptopals.MD4.initial block 9)[2] := by
      rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 9]
      exact shift3 _ _
    _ = (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] := by
      rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 8]
      exact shift2 _ _

/-- The guarded m5/m6/m8/m9 low-c5 fallback explicitly replays b2.
    Prefix ten still contains that output in its fourth register. -/
theorem low_correction_preserves_b2 (block : Block) (bit : BitVec 5)
    (guards : Cryptopals.MD4C5LowLoop55.guards block bit) :
    b2Word (Cryptopals.MD4C5M6Fallback55.correction block bit) =
      b2Word block := by
  have joined := Cryptopals.MD4C5M6Fallback55.guarded_prefix10_rejoins
    block (Cryptopals.MD4C5M6Fallback55.correction block bit) bit
    (Cryptopals.MD4C5M6Fallback55.correction_prefix5 block bit).symm
    (Cryptopals.MD4C5M6Fallback55.correction_word5 block bit)
    (Cryptopals.MD4C5M6Fallback55.correction_word6 block bit)
    (Cryptopals.MD4C5M6Fallback55.correction_other_word block bit
      ⟨7, by decide⟩ (by decide))
    (Cryptopals.MD4C5M6Fallback55.correction_word8 block bit)
    (Cryptopals.MD4C5M6Fallback55.correction_word9 block bit)
    guards
  calc
    b2Word (Cryptopals.MD4C5M6Fallback55.correction block bit) =
        (firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4C5M6Fallback55.correction block bit) 10)[3] :=
      (b2_of_prefix10 _).symm
    _ = (firstRoundPrefix Cryptopals.MD4.initial block 10)[3] :=
      congrArg (fun state : Cryptopals.MD4.State => state[3]) joined
    _ = b2Word block := b2_of_prefix10 block

theorem checked25_preserves_b2 (block final : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block =
      some final) : b2Word final = b2Word block := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact low_correction_preserves_b2 block (9#5) guards

theorem checked26_preserves_b2 (block final : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block =
      some final) : b2Word final = b2Word block := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact low_correction_preserves_b2 block (10#5) guards

theorem checked28_preserves_b2 (block final : Block)
    (accepted : Cryptopals.MD4C5LowTo28.correct28Checked block =
      some final) : b2Word final = b2Word block := by
  unfold Cryptopals.MD4C5LowTo28.correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (show firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4C5Bit29Correction55.correction block) 8 =
          firstRoundPrefix Cryptopals.MD4.initial block 8 by
        exact prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _
          8 (by decide))

private theorem repair_following_keeps_prefix8
    (block : Block) (start : Fin 12) (targets : Fin 16 → Word)
    (count : Nat) (within : count ≤ 4) (early : 8 ≤ start.val) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairFollowing Cryptopals.MD4.initial block start targets count) 8 =
        firstRoundPrefix Cryptopals.MD4.initial block 8 := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [repair_succ Cryptopals.MD4.initial block start targets count
        (by omega)]
      rw [force_first_round_step_preserves_prefix _ _ _ _ 8
        (by simpa using (show 8 ≤ start.val + 1 + count by omega))]
      exact ih (by omega)

theorem signed_m8_preserves_b2 (block : Block) (bit : BitVec 5) :
    b2Word (Cryptopals.MD4C5M8Correction55.corrected block bit) =
      b2Word block := by
  unfold Cryptopals.MD4C5M8Correction55.corrected modifyAndRepair
  change (firstRoundPrefix Cryptopals.MD4.initial
    (repairFollowing Cryptopals.MD4.initial _ ⟨8, by decide⟩ _ 4) 8)[1] = _
  rw [repair_following_keeps_prefix8 _ ⟨8, by decide⟩ _ 4
    (by decide) (by decide)]
  exact congrArg (fun state : Cryptopals.MD4.State => state[1])
    (prefix_rewrite_preserves_before _ _ ⟨8, by decide⟩ _ 8 (by decide))

private theorem correct29_preserves_b2 (block : Block) :
    b2Word (Cryptopals.MD4C5M8Loop55.correct29IfNeeded block) =
      b2Word block := by
  by_cases met : Cryptopals.MD4C5M8Loop55.bit29Met block
  · simp [Cryptopals.MD4C5M8Loop55.correct29IfNeeded, met]
  · simpa only [Cryptopals.MD4C5M8Loop55.correct29IfNeeded,
      met, ↓reduceIte] using signed_m8_preserves_b2 block (20 : BitVec 5)

private theorem correct30_preserves_b2 (block : Block) :
    b2Word (Cryptopals.MD4C5M8Loop55.correct30IfNeeded block) =
      b2Word block := by
  by_cases met : Cryptopals.MD4C5M8Loop55.bit30Set block
  · simp [Cryptopals.MD4C5M8Loop55.correct30IfNeeded, met]
  · simpa only [Cryptopals.MD4C5M8Loop55.correct30IfNeeded,
      met, ↓reduceIte] using signed_m8_preserves_b2 block (21 : BitVec 5)

theorem signed_tail_preserves_b2 (block : Block) :
    b2Word (Cryptopals.MD4C5M8Loop55.runSignedM8Tail block) =
      b2Word block := by
  rw [Cryptopals.MD4C5M8Loop55.runSignedM8Tail,
    correct30_preserves_b2, correct29_preserves_b2]

theorem checked31_preserves_b2 (block final : Block)
    (accepted : Cryptopals.MD4C5M14Tail55.correct31Checked block =
      some final) : b2Word final = b2Word block := by
  unfold Cryptopals.MD4C5M14Tail55.correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (show firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4C5Bit32Correction55.table3Correction block) 8 =
          firstRoundPrefix Cryptopals.MD4.initial block 8 by
        exact prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _
          8 (by decide))

theorem c5_stages_preserve_b2 (block after25 after26 after28 final : Block)
    (first : Cryptopals.MD4C5LowLoop55.correct25Checked block = some after25)
    (second : Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26)
    (third : Cryptopals.MD4C5LowTo28.correct28Checked after26 = some after28)
    (fourth : Cryptopals.MD4C5M14Tail55.correct31Checked
      (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) = some final) :
    b2Word final = b2Word block := by
  calc
    b2Word final = b2Word
        (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) :=
      checked31_preserves_b2 _ final fourth
    _ = b2Word after28 := signed_tail_preserves_b2 after28
    _ = b2Word after26 := checked28_preserves_b2 after26 after28 third
    _ = b2Word after25 := checked26_preserves_b2 after25 after26 second
    _ = b2Word block := checked25_preserves_b2 block after25 first

theorem ready_c5_preserves_a6_d6_shields (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields31 : Cryptopals.MD4C5M14Tail55.selectorShields block)
    (readyB5 : Cryptopals.MD4B5GuardTransport55.allGuards block) :
    ∃ final,
      (firstRoundPrefix Cryptopals.MD4.initial final 4)[1] =
        (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] ∧
      b2Word final = b2Word block ∧
      Cryptopals.MD4B5GuardTransport55.allGuards final := by
  obtain ⟨after25, after26, after28, final,
      first, second, third, fourth, _, _, _, _, _⟩ :=
    Cryptopals.MD4C5LowTo28.initially_ready_complete_c5_stage block
      ready25 ready26 ready28 shields31
  have afterLow := Cryptopals.MD4B5GuardTransport55.c5_accepted_low_stage_preserves_all_guards
    block after25 after26 readyB5 first second
  have after28Ready := Cryptopals.MD4B5GuardTransport55.c5_checked28_preserves_all_guards
    after26 after28 afterLow third
  have afterTail := Cryptopals.MD4B5GuardTransport55.c5_signed_tail_preserves_all_guards
    after28 after28Ready
  exact ⟨final,
    Cryptopals.MD4A6C5Shield55.c5_stages_preserve_b1
      block after25 after26 after28 final first second third fourth,
    c5_stages_preserve_b2 block after25 after26 after28 final
      first second third fourth,
    Cryptopals.MD4B5GuardTransport55.c5_checked31_preserves_all_guards
      _ final afterTail fourth⟩

theorem source_through_c5_a6_d6_shields (block : Block) :
    ∃ final,
      Cryptopals.MD4A6Ordered55.allA6Shields final ∧
      Cryptopals.MD4D6Ordered55.b2Shield final ∧
      Cryptopals.MD4B5GuardTransport55.allGuards final := by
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
  obtain ⟨final, sameB1, sameB2, b5Guards⟩ :=
    ready_c5_preserves_a6_d6_shields afterD5
      (lowAfter (9#5) low25) (lowAfter (10#5) low26)
      ready28 shields31
      (Cryptopals.MD4B5GuardTransport55.source_after_a5_d5_all_guards block)
  have a6Shields :=
    Cryptopals.MD4A6ShieldTransport55.source_after_a5_d5_a6_shields block
  have d6Shield :=
    Cryptopals.MD4D6ShieldTransport55.source_after_a5_d5_d6_shield block
  refine ⟨final, ?_, ?_, b5Guards⟩
  · unfold Cryptopals.MD4A6Ordered55.allA6Shields
      Cryptopals.MD4A6Ordered55.b1Shield at a6Shields ⊢
    rw [sameB1]
    exact a6Shields
  · unfold Cryptopals.MD4D6Ordered55.b2Shield at d6Shield ⊢
    change (b2Word final).getLsbD 30 = true
    rw [sameB2]
    exact d6Shield

end Cryptopals.MD4D6C5Shield55
