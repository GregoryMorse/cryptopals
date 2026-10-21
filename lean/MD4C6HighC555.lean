import MD4C6HighSource55
import MD4C5LowTo28

set_option autoImplicit false

namespace Cryptopals.MD4C6HighC555

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4GeneralRepair55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private theorem four_shift_coordinates (state : Cryptopals.MD4.State)
    (first second third fourth : Word) :
    (Cryptopals.MD4StateShift55.shiftState
      (Cryptopals.MD4StateShift55.shiftState
        (Cryptopals.MD4StateShift55.shiftState
          (Cryptopals.MD4StateShift55.shiftState state first) second) third)
        fourth)[0] = first ∧
    (Cryptopals.MD4StateShift55.shiftState
      (Cryptopals.MD4StateShift55.shiftState
        (Cryptopals.MD4StateShift55.shiftState
          (Cryptopals.MD4StateShift55.shiftState state first) second) third)
        fourth)[2] = third ∧
    (Cryptopals.MD4StateShift55.shiftState
      (Cryptopals.MD4StateShift55.shiftState
        (Cryptopals.MD4StateShift55.shiftState
          (Cryptopals.MD4StateShift55.shiftState state first) second) third)
        fourth)[3] = second := by
  exact ⟨rfl, rfl, rfl⟩

private theorem prefix10_coordinates (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial block 10)[0] =
      (firstRoundPrefix Cryptopals.MD4.initial block 7)[1] ∧
    (firstRoundPrefix Cryptopals.MD4.initial block 10)[2] =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] ∧
    (firstRoundPrefix Cryptopals.MD4.initial block 10)[3] =
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] := by
  have expanded := Cryptopals.MD4StateShift55.first_four_expansion
    Cryptopals.MD4.initial block 6
  have coords := four_shift_coordinates
    (firstRoundPrefix Cryptopals.MD4.initial block 6)
    (firstRoundPrefix Cryptopals.MD4.initial block 7)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 8)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 9)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 10)[1]
  constructor
  · exact (congrArg (fun state : Cryptopals.MD4.State => state[0])
      expanded).trans coords.1
  constructor
  · exact (congrArg (fun state : Cryptopals.MD4.State => state[2])
      expanded).trans coords.2.1
  · exact (congrArg (fun state : Cryptopals.MD4.State => state[3])
      expanded).trans coords.2.2

/-- The guarded m5/m6/m8/m9 c5 correction changes d2 only at its
    selected lower bit, rejoins by step ten, and retains all high-c6 guards. -/
theorem low_c5_correction_preserves_high_ready (block : Block)
    (bit : BitVec 5) (valid : bit = 9#5 ∨ bit = 10#5)
    (guard : Cryptopals.MD4C5LowLoop55.guards block bit)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4C5M6Fallback55.correction block bit) := by
  let final := Cryptopals.MD4C5M6Fallback55.correction block bit
  have prefix5 := Cryptopals.MD4C5M6Fallback55.correction_prefix5 block bit
  have prefix10 := Cryptopals.MD4C5M6Fallback55.guarded_prefix10_rejoins
    block final bit prefix5.symm
    (Cryptopals.MD4C5M6Fallback55.correction_word5 block bit)
    (Cryptopals.MD4C5M6Fallback55.correction_word6 block bit)
    (Cryptopals.MD4C5M6Fallback55.correction_other_word
      block bit ⟨7, by decide⟩ (by decide))
    (Cryptopals.MD4C5M6Fallback55.correction_word8 block bit)
    (Cryptopals.MD4C5M6Fallback55.correction_word9 block bit)
    guard
  have d2Zero :=
    (Cryptopals.MD4C5LowTo28.low_guard_iff_first_round_outputs
      block bit).1 guard |>.1
  have d2Changed :=
    Cryptopals.MD4C5M6Fallback55.correction_d2_exact_bit
      block bit d2Zero
  have maskBitZero :
      (Cryptopals.MD4C5M5Correction55.stateMask bit).getLsbD 22 =
        false := by
    rcases valid with rfl | rfl <;> decide
  have d2Bit :
      (firstRoundPrefix Cryptopals.MD4.initial final 6)[1].getLsbD 22 =
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1].getLsbD 22 := by
    rw [d2Changed, BitVec.add_eq_or_of_and_eq_zero _ _ d2Zero,
      BitVec.getLsbD_or, maskBitZero]
    simp
  have d2Mask := Cryptopals.MD4C6HighSource55.same_mask22_of_bit
    _ _ d2Bit
  obtain ⟨c2Zero, d2Aligned, b2Zero, a3Zero⟩ :=
    (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round block).1 ready
  have oldCoords := prefix10_coordinates block
  have newCoords := prefix10_coordinates final
  apply (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round final).2
  constructor
  · rw [← newCoords.1, prefix10, oldCoords.1]
    exact c2Zero
  constructor
  · rw [show (firstRoundPrefix Cryptopals.MD4.initial final 6)[1]
      &&& Cryptopals.MD4C6HighSource55.mask =
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1]
      &&& Cryptopals.MD4C6HighSource55.mask from d2Mask]
    rw [congrArg (fun state : Cryptopals.MD4.State =>
      state[1] &&& Cryptopals.MD4C6HighSource55.mask) prefix5]
    exact d2Aligned
  constructor
  · rw [← newCoords.2.2, prefix10, oldCoords.2.2]
    exact b2Zero
  · rw [← newCoords.2.1, prefix10, oldCoords.2.1]
    exact a3Zero

theorem checked25_preserves_high_ready (block final : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block =
      some final) :
    Cryptopals.MD4C6HighOrdered55.highReady final := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met guard
  · cases accepted; exact ready
  · cases accepted
    exact low_c5_correction_preserves_high_ready block (9#5)
      (Or.inl rfl) guard ready

theorem checked26_preserves_high_ready (block final : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block =
      some final) :
    Cryptopals.MD4C6HighOrdered55.highReady final := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met guard
  · cases accepted; exact ready
  · cases accepted
    exact low_c5_correction_preserves_high_ready block (10#5)
      (Or.inr rfl) guard ready

theorem bit28_c5_correction_preserves_high_ready (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4C5Bit29Correction55.correction block) := by
  have sameEarly (count : Nat) (within : count ≤ 9) :
      firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4C5Bit29Correction55.correction block) count =
      firstRoundPrefix Cryptopals.MD4.initial block count := by
    unfold Cryptopals.MD4C5Bit29Correction55.correction
    exact prefix_rewrite_preserves_before Cryptopals.MD4.initial
      block ⟨14, by decide⟩ _ count
        (Nat.le_trans within (by decide))
  have prior :=
    (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round block).1 ready
  apply (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round
    (Cryptopals.MD4C5Bit29Correction55.correction block)).2
  rw [sameEarly 7 (by decide), sameEarly 6 (by decide),
    sameEarly 5 (by decide), sameEarly 8 (by decide),
    sameEarly 9 (by decide)]
  exact prior

theorem checked28_preserves_high_ready (block final : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (accepted : Cryptopals.MD4C5LowTo28.correct28Checked block =
      some final) :
    Cryptopals.MD4C6HighOrdered55.highReady final := by
  unfold Cryptopals.MD4C5LowTo28.correct28Checked at accepted
  split_ifs at accepted with met guard
  · cases accepted; exact ready
  · cases accepted
    exact bit28_c5_correction_preserves_high_ready block ready

private theorem signed_m8_keeps_early (block : Block) (bit : BitVec 5)
    (count : Nat) (within : count ≤ 8) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4C5M8Correction55.corrected block bit) count =
    firstRoundPrefix Cryptopals.MD4.initial block count := by
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨8, by decide⟩ (Cryptopals.MD4C5M8Correction55.signedM8 block bit)
  have repairs : ∀ n ≤ 4,
      firstRoundPrefix Cryptopals.MD4.initial
        (repairFollowing Cryptopals.MD4.initial changed
          ⟨8, by decide⟩
          (fun step => (firstRoundPrefix Cryptopals.MD4.initial block
            (step.val + 1))[1]) n) count =
        firstRoundPrefix Cryptopals.MD4.initial changed count := by
    intro n bound
    induction n with
    | zero => rfl
    | succ n ih =>
        rw [repair_succ Cryptopals.MD4.initial changed
          ⟨8, by decide⟩ _ n (by omega)]
        rw [force_first_round_step_preserves_prefix _ _ _ _ count
          (by simpa using (show count ≤ 8 + 1 + n by omega))]
        exact ih (by omega)
  change firstRoundPrefix Cryptopals.MD4.initial
    (repairFollowing Cryptopals.MD4.initial changed
      ⟨8, by decide⟩
      (fun step => (firstRoundPrefix Cryptopals.MD4.initial block
        (step.val + 1))[1]) 4) count = _
  rw [repairs 4 (by decide)]
  exact prefix_rewrite_preserves_before Cryptopals.MD4.initial block
    ⟨8, by decide⟩ (Cryptopals.MD4C5M8Correction55.signedM8 block bit)
    count within

theorem signed_m8_preserves_high_ready (block : Block) (bit : BitVec 5)
    (valid : bit = 20#5 ∨ bit = 21#5)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4C5M8Correction55.corrected block bit) := by
  let final := Cryptopals.MD4C5M8Correction55.corrected block bit
  have same8 := signed_m8_keeps_early block bit 8 (by decide)
  have changedWord : final[8] =
      Cryptopals.MD4C5M8Correction55.signedM8 block bit := by
    simpa only [final, Cryptopals.MD4C5M8Correction55.corrected] using
      (modify_and_repair_keeps_changed_word Cryptopals.MD4.initial
        block ⟨8, by decide⟩
        (Cryptopals.MD4C5M8Correction55.signedM8 block bit))
  have a3Changed :
      (firstRoundPrefix Cryptopals.MD4.initial final 9)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] ^^^
        ((1 : Word) <<< (bit + 3).toNat) := by
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial final 8) 0 8 final)[1] = _
    rw [first_round_step_output, same8,
      first_round_read final 8 (by decide), changedWord]
    have original :
        (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] =
        forwardFirst
          (firstRoundPrefix Cryptopals.MD4.initial block 8)[0]
          (firstRoundPrefix Cryptopals.MD4.initial block 8)[1]
          (firstRoundPrefix Cryptopals.MD4.initial block 8)[2]
          (firstRoundPrefix Cryptopals.MD4.initial block 8)[3]
          block[8] 3 := by
      change (Cryptopals.MD4.roundStep
        (firstRoundPrefix Cryptopals.MD4.initial block 8)
        0 8 block)[1] = _
      rw [first_round_step_output, first_round_read block 8 (by decide)]
      rfl
    rw [original]
    have rotation : Cryptopals.MD4.shift 0 8 = 3 := by decide
    rw [rotation]
    simpa only using
      (Cryptopals.MD4C5M8Correction55.signed_m8_toggles_one_a3_bit
        block bit)
  have deltaZero : ((1 : Word) <<< (bit + 3).toNat).getLsbD 22 =
      false := by
    rcases valid with rfl | rfl <;> decide
  have a3Bit :
      (firstRoundPrefix Cryptopals.MD4.initial final 9)[1].getLsbD 22 =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1].getLsbD 22 := by
    rw [a3Changed, BitVec.getLsbD_xor, deltaZero]
    simp
  have a3Mask := Cryptopals.MD4C6HighSource55.same_mask22_of_bit
    _ _ a3Bit
  obtain ⟨c2Zero, d2Aligned, b2Zero, a3Zero⟩ :=
    (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round block).1 ready
  apply (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round final).2
  constructor
  · rw [signed_m8_keeps_early block bit 7 (by decide)]
    exact c2Zero
  constructor
  · rw [signed_m8_keeps_early block bit 6 (by decide),
      signed_m8_keeps_early block bit 5 (by decide)]
    exact d2Aligned
  constructor
  · rw [signed_m8_keeps_early block bit 8 (by decide)]
    exact b2Zero
  · rw [show (firstRoundPrefix Cryptopals.MD4.initial final 9)[1]
      &&& Cryptopals.MD4C6HighSource55.mask =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1]
      &&& Cryptopals.MD4C6HighSource55.mask from a3Mask]
    exact a3Zero

theorem checked29_preserves_high_ready (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4C5M8Loop55.correct29IfNeeded block) := by
  by_cases met : Cryptopals.MD4C5M8Loop55.bit29Met block
  · simpa [Cryptopals.MD4C5M8Loop55.correct29IfNeeded, met]
      using ready
  · simpa [Cryptopals.MD4C5M8Loop55.correct29IfNeeded, met]
      using signed_m8_preserves_high_ready block (20#5)
        (Or.inl rfl) ready

theorem checked30_preserves_high_ready (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4C5M8Loop55.correct30IfNeeded block) := by
  by_cases met : Cryptopals.MD4C5M8Loop55.bit30Set block
  · simpa [Cryptopals.MD4C5M8Loop55.correct30IfNeeded, met]
      using ready
  · simpa [Cryptopals.MD4C5M8Loop55.correct30IfNeeded, met]
      using signed_m8_preserves_high_ready block (21#5)
        (Or.inr rfl) ready

theorem signed_tail_preserves_high_ready (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4C5M8Loop55.runSignedM8Tail block) := by
  unfold Cryptopals.MD4C5M8Loop55.runSignedM8Tail
  exact checked30_preserves_high_ready _
    (checked29_preserves_high_ready block ready)

private theorem table3_keeps_early (block : Block) (count : Nat)
    (within : count ≤ 14) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4C5Bit32Correction55.table3Correction block) count =
    firstRoundPrefix Cryptopals.MD4.initial block count := by
  exact prefix_rewrite_preserves_before Cryptopals.MD4.initial block
    ⟨14, by decide⟩ _ count within

theorem table3_preserves_high_ready (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4C5Bit32Correction55.table3Correction block) := by
  apply (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round _).2
  obtain ⟨c2, d2, b2, a3⟩ :=
    (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round block).1 ready
  rw [table3_keeps_early block 5 (by decide),
    table3_keeps_early block 6 (by decide),
    table3_keeps_early block 7 (by decide),
    table3_keeps_early block 8 (by decide),
    table3_keeps_early block 9 (by decide)]
  exact ⟨c2, d2, b2, a3⟩

theorem checked31_preserves_high_ready (block final : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (accepted : Cryptopals.MD4C5M14Tail55.correct31Checked block =
      some final) :
    Cryptopals.MD4C6HighOrdered55.highReady final := by
  by_cases met : Cryptopals.MD4C5M14Tail55.bit31Met block
  · simp only [Cryptopals.MD4C5M14Tail55.correct31Checked, met,
      ↓reduceIte] at accepted
    cases accepted
    exact ready
  · by_cases guards :
        Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block
    · simp only [Cryptopals.MD4C5M14Tail55.correct31Checked, met,
        guards, ↓reduceIte] at accepted
      cases accepted
      exact table3_preserves_high_ready block ready
    · simp [Cryptopals.MD4C5M14Tail55.correct31Checked, met,
        guards] at accepted

set_option maxHeartbeats 1000000 in
theorem ready_c5_preserves_high_ready (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields31 : Cryptopals.MD4C5M14Tail55.selectorShields block)
    (highReady : Cryptopals.MD4C6HighOrdered55.highReady block) :
    ∃ final, Cryptopals.MD4C6HighOrdered55.highReady final := by
  obtain ⟨after25, after26, after28, final,
    first, second, third, fourth, _, _, _, _, _⟩ :=
      Cryptopals.MD4C5LowTo28.initially_ready_complete_c5_stage block
        ready25 ready26 ready28 shields31
  have high25 := checked25_preserves_high_ready block after25
    highReady first
  have high26 := checked26_preserves_high_ready after25 after26
    high25 second
  have high28 := checked28_preserves_high_ready after26 after28
    high26 third
  have highTail := signed_tail_preserves_high_ready after28 high28
  exact ⟨final, checked31_preserves_high_ready _ final highTail fourth⟩

set_option maxHeartbeats 1000000 in
theorem source_through_c5_high_ready (block : Block) :
    ∃ final, Cryptopals.MD4C6HighOrdered55.highReady final := by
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
  exact ready_c5_preserves_high_ready afterD5
    (lowAfter (9#5) low25) (lowAfter (10#5) low26)
    ready28 shields31
    (Cryptopals.MD4C6HighSource55.source_after_a5_d5_high_ready block)

end Cryptopals.MD4C6HighC555
