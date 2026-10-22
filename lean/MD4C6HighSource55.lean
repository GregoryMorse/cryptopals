import MD4C6HighOrdered55

set_option autoImplicit false

namespace Cryptopals.MD4C6HighSource55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def mask : Word := Cryptopals.MD4C6Bit32Correction55.mask22

/-- Express the high-c6 repair's four preconditions as source first-round
    outputs, so each source target can be checked independently. -/
theorem high_ready_iff_first_round (block : Block) :
    Cryptopals.MD4C6HighOrdered55.highReady block ↔
      (firstRoundPrefix Cryptopals.MD4.initial block 7)[1] &&& mask = 0 ∧
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] &&& mask =
        (firstRoundPrefix Cryptopals.MD4.initial block 5)[1] &&& mask ∧
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] &&& mask = 0 ∧
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] &&& mask = 0 := by
  have c2 : forwardFirst
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[0]
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[2]
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[3]
      block[6] 11 =
        (firstRoundPrefix Cryptopals.MD4.initial block 7)[1] := by
    change _ =
      (Cryptopals.MD4.roundStep
        (firstRoundPrefix Cryptopals.MD4.initial block 6) 0 6 block)[1]
    rw [first_round_step_output]
    simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  have b2 : forwardFirst
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[3]
      (firstRoundPrefix Cryptopals.MD4.initial block 7)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[2]
      block[7] 19 =
        (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] := by
    change _ =
      (Cryptopals.MD4.roundStep
        (firstRoundPrefix Cryptopals.MD4.initial block 7) 0 7 block)[1]
    rw [first_round_step_output,
      Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 6]
    simp [Cryptopals.MD4StateShift55.shiftState, inputWord,
      Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  have a3 : forwardFirst
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[2]
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 7)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1]
      block[8] 3 =
        (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] := by
    change _ =
      (Cryptopals.MD4.roundStep
        (firstRoundPrefix Cryptopals.MD4.initial block 8) 0 8 block)[1]
    rw [first_round_step_output,
      Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 7,
      Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 6]
    simp [Cryptopals.MD4StateShift55.shiftState, inputWord,
      Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  have d2 : (firstRoundPrefix Cryptopals.MD4.initial block 6)[2] =
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[1] := by
    rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
      Cryptopals.MD4.initial block 5]
    have shifted (state : Cryptopals.MD4.State) (output : Word) :
        (Cryptopals.MD4StateShift55.shiftState state output)[2] =
          state[1] := by rfl
    exact shifted _ _
  unfold Cryptopals.MD4C6HighOrdered55.highReady
    Cryptopals.MD4C6Bit32Correction55.c6Prepared
  dsimp only
  rw [c2, b2, a3, d2]
  rfl

/-- The exact first ten source writes establish the bit-31 correction's
    four prepared guards, including the a3/b2 bit-22 relation. -/
theorem first_ten_high_ready (block : Block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4FirstMiddle55.firstTen block) := by
  let early := Cryptopals.MD4FirstLowGuards55.firstEight block
  let final := Cryptopals.MD4FirstMiddle55.firstTen block
  have sameEarly (count : Nat) (within : count ≤ 8) :
      firstRoundPrefix Cryptopals.MD4.initial final count =
      firstRoundPrefix Cryptopals.MD4.initial early count := by
    unfold final Cryptopals.MD4FirstMiddle55.firstTen
      Cryptopals.MD4FirstMiddle55.afterD3
      Cryptopals.MD4FirstMiddle55.afterA3
    rw [force_first_round_step_preserves_prefix
      Cryptopals.MD4.initial _ ⟨9, by decide⟩ _ count
        (Nat.le_trans within (by decide))]
    exact force_first_round_step_preserves_prefix
      Cryptopals.MD4.initial early ⟨8, by decide⟩ _ count within
  obtain ⟨d2Aligned, c2Zero, b2Zero⟩ :=
    Cryptopals.MD4FirstLowGuards55.first_eight_high_guards block
  have a3Aligned :=
    (Cryptopals.MD4FirstMiddle55.first_ten_a3_path block).2.2
  have included : Cryptopals.MD4FirstMiddle55.a3Aligned &&&
      Cryptopals.MD4TargetBits55.bit 22 =
        Cryptopals.MD4TargetBits55.bit 22 := by decide +kernel
  have a3Zero : (firstRoundPrefix Cryptopals.MD4.initial final 9)[1]
      &&& Cryptopals.MD4TargetBits55.bit 22 = 0 := by
    have aligned := Cryptopals.MD4TargetBits55.masked_eq_of_included
      (firstRoundPrefix Cryptopals.MD4.initial final 9)[1]
      (firstRoundPrefix Cryptopals.MD4.initial early 8)[1]
      Cryptopals.MD4FirstMiddle55.a3Aligned
      (Cryptopals.MD4TargetBits55.bit 22) included a3Aligned
    exact aligned.trans b2Zero
  apply (high_ready_iff_first_round final).2
  dsimp only [mask]
  simp only [Cryptopals.MD4C6Bit32Correction55.mask22]
  constructor
  · rw [sameEarly 7 (by decide)]
    exact c2Zero
  constructor
  · rw [sameEarly 6 (by decide), sameEarly 5 (by decide)]
    exact d2Aligned
  constructor
  · rw [sameEarly 8 (by decide)]
    exact b2Zero
  · exact a3Zero

theorem first_round_source_keeps_early (block : Block) (count : Nat)
    (within : count ≤ 9) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) count =
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) count := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
    Cryptopals.MD4FirstM14Guards55.afterC4
    Cryptopals.MD4FirstM14Guards55.afterD4
    Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
    Cryptopals.MD4FirstMiddleTail55.afterB3
    Cryptopals.MD4FirstMiddleTail55.afterC3
  rw [force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial _ ⟨15, by decide⟩ _ count
      (Nat.le_trans within (by decide))]
  rw [force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial _ ⟨14, by decide⟩ _ count
      (Nat.le_trans within (by decide))]
  rw [force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial _ ⟨13, by decide⟩ _ count
      (Nat.le_trans within (by decide))]
  rw [force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial _ ⟨12, by decide⟩ _ count
      (Nat.le_trans within (by decide))]
  rw [force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial _ ⟨11, by decide⟩ _ count
      (Nat.le_trans within (by decide))]
  exact force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial _ ⟨10, by decide⟩ _ count
      (Nat.le_trans within (by decide))

/-- The actual sixteen-write first-round source enters the high-c6 branch
    with all four bit-22 preconditions established. -/
theorem first_round_source_high_ready (block : Block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) := by
  let source := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
  let early := Cryptopals.MD4FirstMiddle55.firstTen block
  have ready := (high_ready_iff_first_round early).1
    (first_ten_high_ready block)
  apply (high_ready_iff_first_round source).2
  rw [first_round_source_keeps_early block 7 (by decide),
    first_round_source_keeps_early block 6 (by decide),
    first_round_source_keeps_early block 5 (by decide),
    first_round_source_keeps_early block 8 (by decide),
    first_round_source_keeps_early block 9 (by decide)]
  exact ready

private theorem a5_fold_preserves_early (edits : List Nat)
    (block : Block) (count : Nat) (range : 5 ≤ count ∧ count ≤ 9) :
    firstRoundPrefix Cryptopals.MD4.initial
      (edits.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block)
      count = firstRoundPrefix Cryptopals.MD4.initial block count := by
  induction edits generalizing block with
  | nil => rfl
  | cons index rest ih =>
      change firstRoundPrefix Cryptopals.MD4.initial
        (rest.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
          (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index))
          count = _
      rw [ih]
      unfold Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
      split_ifs
      · rfl
      · simpa only [Cryptopals.MD4A5Selector55.repairA5Step] using
          (Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
            Cryptopals.MD4.initial block
            (Cryptopals.MD4A5Selector55.signedA5M0 block index)
            count ⟨range.1, by omega⟩)

theorem run_a5_preserves_high_ready (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4A5FullLoop55.runA5 block) := by
  have sameEarly (count : Nat) (range : 5 ≤ count ∧ count ≤ 9) :
      firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4A5FullLoop55.runA5 block) count =
          firstRoundPrefix Cryptopals.MD4.initial block count := by
    unfold Cryptopals.MD4A5FullLoop55.runA5
    exact a5_fold_preserves_early _ block count range
  have source := (high_ready_iff_first_round block).1 ready
  apply (high_ready_iff_first_round
    (Cryptopals.MD4A5FullLoop55.runA5 block)).2
  rw [sameEarly 7 (by decide), sameEarly 6 (by decide),
    sameEarly 5 (by decide), sameEarly 8 (by decide),
    sameEarly 9 (by decide)]
  exact source

theorem d5_bit18_correction_preserves_high_ready (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4D5M1Correction55.correction block) := by
  have same (step : Fin 16) (other : step.val ≠ 1) :=
    Cryptopals.MD4D5M1Correction55.correction_replays_other_first_round_outputs
      block guards step other
  have prior := (high_ready_iff_first_round block).1 ready
  apply (high_ready_iff_first_round
    (Cryptopals.MD4D5M1Correction55.correction block)).2
  rw [show (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4D5M1Correction55.correction block) 7)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 7)[1] from
        same ⟨6, by decide⟩ (by decide),
    show (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4D5M1Correction55.correction block) 6)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] from
        same ⟨5, by decide⟩ (by decide),
    show (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4D5M1Correction55.correction block) 5)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[1] from
        same ⟨4, by decide⟩ (by decide),
    show (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4D5M1Correction55.correction block) 8)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] from
        same ⟨7, by decide⟩ (by decide),
    show (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4D5M1Correction55.correction block) 9)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] from
        same ⟨8, by decide⟩ (by decide)]
  exact prior

theorem d5_bit18_checked_preserves_high_ready (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded block) := by
  by_cases met : Cryptopals.MD4D5HighLoop55.bit18TargetMet block
  · simpa [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded, met]
      using ready
  · simpa [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded, met]
      using d5_bit18_correction_preserves_high_ready block guards ready

private theorem high_delta_low20_zero (index : Nat)
    (valid : Cryptopals.MD4D5HighLoop55.highPosition index) :
    ((1 : Word) <<< (index - 5)).setWidth 20 = 0 := by
  simp only [Cryptopals.MD4D5HighLoop55.highPosition,
    List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl
  all_goals decide +kernel

private theorem low20_equal_bit19 (left right : Word)
    (same : left.setWidth 20 = right.setWidth 20) :
    left.getLsbD 19 = right.getLsbD 19 := by
  have bit := congrArg (fun value : BitVec 20 => value.getLsbD 19) same
  simpa using bit

private theorem add_high_keeps_bit19 (value delta : Word)
    (zero : delta.setWidth 20 = 0) :
    (value + delta).getLsbD 19 = value.getLsbD 19 := by
  have low := BitVec.setWidth_add value delta (i := 20) (by decide)
  rw [zero, add_zero] at low
  exact low20_equal_bit19 _ _ low

private theorem sub_high_keeps_bit19 (value delta : Word)
    (zero : delta.setWidth 20 = 0) :
    (value - delta).getLsbD 19 = value.getLsbD 19 := by
  have negZero : (-delta).setWidth 20 = 0 := by
    rw [BitVec.setWidth_neg_of_le (by decide), zero]
    simp
  simpa only [sub_eq_add_neg] using
    add_high_keeps_bit19 value (-delta) negZero

private theorem m4_signed_edit_keeps_a2_bit22
    (state : Cryptopals.MD4.State) (word delta : Word)
    (zero : delta.setWidth 20 = 0) (add : Bool) :
    (forwardFirst state[0] state[1] state[2] state[3]
      (if add then word + delta else word - delta) 3).getLsbD 22 =
    (forwardFirst state[0] state[1] state[2] state[3] word 3).getLsbD 22 := by
  have rotate (value : Word) :
      (value.rotateLeft 3).getLsbD 22 = value.getLsbD 19 := by simp
  cases add
  · simp only [Bool.false_eq_true, ↓reduceIte, forwardFirst, rotate]
    have rearrange :
        state[0] + choose state[1] state[2] state[3] + (word - delta) =
          (state[0] + choose state[1] state[2] state[3] + word) - delta := by
      simp [sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
    rw [rearrange]
    exact sub_high_keeps_bit19 _ delta zero
  · simp only [↓reduceIte, forwardFirst, rotate]
    have rearrange :
        state[0] + choose state[1] state[2] state[3] + (word + delta) =
          (state[0] + choose state[1] state[2] state[3] + word) + delta := by
      simp [add_assoc, add_comm, add_left_comm]
    rw [rearrange]
    exact add_high_keeps_bit19 _ delta zero

theorem same_mask22_of_bit (left right : Word)
    (same : left.getLsbD 22 = right.getLsbD 22) :
    left &&& Cryptopals.MD4C6Bit32Correction55.mask22 =
      right &&& Cryptopals.MD4C6Bit32Correction55.mask22 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [BitVec.getLsbD_and]
  by_cases chosen : index = 22
  · subst index
    have one : Cryptopals.MD4C6Bit32Correction55.mask22.getLsbD 22 =
        true := by decide
    simpa only [one, Bool.and_true] using same
  · have zero : Cryptopals.MD4C6Bit32Correction55.mask22.getLsbD
        index = false := by
      by_cases early : index < 22
      · change ((1 : Word) <<< 22).getLsbD index = false
        rw [BitVec.getLsbD_shiftLeft]
        simp [early]
      · have positive : index - 22 ≠ 0 := by omega
        have oneZero : Nat.testBit 1 (index - 22) = false := by
          cases h : Nat.testBit 1 (index - 22) with
          | false => rfl
          | true =>
              have impossible :=
                Nat.testBit_one_eq_true_iff_self_eq_zero.mp h
              exact False.elim (positive impossible)
        change ((1 : Word) <<< 22).getLsbD index = false
        rw [BitVec.getLsbD_shiftLeft]
        simp [within, early, BitVec.getLsbD_ofNat, oneZero]
    simp only [zero, Bool.and_false]

theorem d5_high_repair_keeps_a2_bit22 (block : Block) (index : Nat)
    (valid : Cryptopals.MD4D5HighLoop55.highPosition index) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4D5HighLoop55.repairHighStep block index) 5)[1]
        &&& Cryptopals.MD4C6Bit32Correction55.mask22 =
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
        &&& Cryptopals.MD4C6Bit32Correction55.mask22 := by
  let repaired := Cryptopals.MD4D5HighLoop55.repairHighStep block index
  let before := firstRoundPrefix Cryptopals.MD4.initial block 4
  let delta : Word := (1 : Word) <<< (index - 5)
  have prior : firstRoundPrefix Cryptopals.MD4.initial repaired 4 =
      before := Cryptopals.MD4D5HighLoop55.repair_high_preserves_early_prefix
        block index 4 (by decide)
  have changed : repaired[4] =
      Cryptopals.MD4D5HighLoop55.signedM4 block index := by
    simpa only [repaired, Cryptopals.MD4D5HighLoop55.repairHighStep]
      using Cryptopals.MD4GeneralRepair55.modify_and_repair_keeps_changed_word
        Cryptopals.MD4.initial block ⟨4, by decide⟩
        (Cryptopals.MD4D5HighLoop55.signedM4 block index)
  have output :
      (firstRoundPrefix Cryptopals.MD4.initial repaired 5)[1].getLsbD 22 =
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[1].getLsbD 22 := by
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial repaired 4)
      0 4 repaired)[1].getLsbD 22 =
      (Cryptopals.MD4.roundStep before 0 4 block)[1].getLsbD 22
    rw [first_round_step_output, first_round_step_output, prior]
    rw [first_round_read repaired 4 (by decide),
      first_round_read block 4 (by decide), changed]
    change (forwardFirst before[0] before[1] before[2] before[3]
      (Cryptopals.MD4D5HighLoop55.signedM4 block index) 3).getLsbD 22 =
      (forwardFirst before[0] before[1] before[2] before[3]
        block[4] 3).getLsbD 22
    have low : delta.setWidth 20 = 0 :=
      high_delta_low20_zero index valid
    unfold Cryptopals.MD4D5HighLoop55.signedM4
    dsimp only
    split_ifs
    · simpa only [delta, Bool.false_eq_true, ↓reduceIte] using
        m4_signed_edit_keeps_a2_bit22 before block[4] delta low false
    · simpa only [delta, ↓reduceIte] using
        m4_signed_edit_keeps_a2_bit22 before block[4] delta low true
  exact same_mask22_of_bit _ _ output

theorem d5_high_repair_preserves_high_ready (block : Block)
    (index : Nat)
    (valid : Cryptopals.MD4D5HighLoop55.highPosition index)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4D5HighLoop55.repairHighStep block index) := by
  let repaired := Cryptopals.MD4D5HighLoop55.repairHighStep block index
  have restored (step : Fin 16)
      (range : 5 ≤ step.val ∧ step.val ≤ 8) :
      (firstRoundPrefix Cryptopals.MD4.initial repaired
        (step.val + 1))[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block
        (step.val + 1))[1] := by
    simpa only [repaired, Cryptopals.MD4D5HighLoop55.repairHighStep] using
      (Cryptopals.MD4GeneralRepair55.modify_and_repair_restores_next_four
        Cryptopals.MD4.initial block ⟨4, by decide⟩
        (Cryptopals.MD4D5HighLoop55.signedM4 block index)
        step (by simpa using range))
  have a2Mask := d5_high_repair_keeps_a2_bit22 block index valid
  obtain ⟨c2Zero, d2Aligned, b2Zero, a3Zero⟩ :=
    (high_ready_iff_first_round block).1 ready
  apply (high_ready_iff_first_round repaired).2
  constructor
  · rw [show (firstRoundPrefix Cryptopals.MD4.initial repaired 7)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 7)[1] from
        restored ⟨6, by decide⟩ (by decide)]
    exact c2Zero
  constructor
  · rw [show (firstRoundPrefix Cryptopals.MD4.initial repaired 6)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] from
        restored ⟨5, by decide⟩ (by decide)]
    rw [show (firstRoundPrefix Cryptopals.MD4.initial repaired 5)[1]
      &&& mask = (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
      &&& mask from a2Mask]
    exact d2Aligned
  constructor
  · rw [show (firstRoundPrefix Cryptopals.MD4.initial repaired 8)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] from
        restored ⟨7, by decide⟩ (by decide)]
    exact b2Zero
  · rw [show (firstRoundPrefix Cryptopals.MD4.initial repaired 9)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] from
        restored ⟨8, by decide⟩ (by decide)]
    exact a3Zero

theorem d5_high_checked_preserves_high_ready (block : Block)
    (index : Nat)
    (valid : Cryptopals.MD4D5HighLoop55.highPosition index)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4D5HighLoop55.repairHighIfNeeded block index) := by
  by_cases met : Cryptopals.MD4D5HighLoop55.highTargetMet block index
  · simpa [Cryptopals.MD4D5HighLoop55.repairHighIfNeeded, met]
      using ready
  · simpa [Cryptopals.MD4D5HighLoop55.repairHighIfNeeded, met]
      using d5_high_repair_preserves_high_ready block index valid ready

theorem d5_high_loop_preserves_high_ready (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4D5HighLoop55.runHighD5 block) := by
  simp only [Cryptopals.MD4D5HighLoop55.runHighD5,
    List.foldl_cons, List.foldl_nil]
  exact d5_high_checked_preserves_high_ready _ 31
    (by simp [Cryptopals.MD4D5HighLoop55.highPosition])
    (d5_high_checked_preserves_high_ready _ 28
      (by simp [Cryptopals.MD4D5HighLoop55.highPosition])
      (d5_high_checked_preserves_high_ready _ 26
        (by simp [Cryptopals.MD4D5HighLoop55.highPosition])
        (d5_high_checked_preserves_high_ready _ 25
          (by simp [Cryptopals.MD4D5HighLoop55.highPosition]) ready)))

theorem complete_d5_preserves_high_ready (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) := by
  unfold Cryptopals.MD4D5HighLoop55.runCompleteD5
  exact d5_high_loop_preserves_high_ready _
    (d5_bit18_checked_preserves_high_ready block guards ready)

theorem source_after_a5_d5_high_ready (block : Block) :
    let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
    let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5) := by
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  have prepared :=
    (Cryptopals.MD4FirstMiddleTail55.full_first_round_guards block).1
  have afterA5Prepared :=
    Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared first prepared
  exact complete_d5_preserves_high_ready afterA5 afterA5Prepared.1
    (run_a5_preserves_high_ready first
      (first_round_source_high_ready block))

/-- Either checked low-c6 branch changes no word before m9. Thus a prepared
    high-c6 branch remains prepared after either accepted low correction. -/
theorem low_checked_preserves_high_ready (block final : Block)
    (bit : BitVec 5) (equal : Bool)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (accepted : Cryptopals.MD4C6Ordered55.correctC6Checked
      block bit equal = some final) :
    Cryptopals.MD4C6HighOrdered55.highReady final := by
  have sameEarly (count : Nat) (within : count ≤ 9) :
      firstRoundPrefix Cryptopals.MD4.initial final count =
        firstRoundPrefix Cryptopals.MD4.initial block count := by
    unfold Cryptopals.MD4C6Ordered55.correctC6Checked at accepted
    split_ifs at accepted with met shield
    · cases accepted; rfl
    · cases accepted
      simpa [Cryptopals.MD4C6Correction55.naitoSignedC6Candidate,
        Cryptopals.MD4C6Correction55.repairM9ForC6] using
        (Cryptopals.MD4SkippedRepair55.preserves_prior block
          ⟨9, by decide⟩
          (Cryptopals.MD4C6Correction55.signedM9 block (bit - 9))
          count within)
  have readyEarly := (high_ready_iff_first_round block).1 ready
  apply (high_ready_iff_first_round final).2
  rw [sameEarly 7 (by decide), sameEarly 6 (by decide),
    sameEarly 5 (by decide), sameEarly 8 (by decide),
    sameEarly 9 (by decide)]
  exact readyEarly

/-- Once the preceding source stages supply both low selectors and the
    separate high guard, all three checked c6 corrections accept in order. -/
theorem ready_run_complete_c6_with_ready (block : Block)
    (shields : Cryptopals.MD4C6Ordered55.allC6LowShields block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    ∃ beforeHigh final,
      Cryptopals.MD4C6Ordered55.runC6LowChecked block = some beforeHigh ∧
      Cryptopals.MD4C6HighOrdered55.highReady beforeHigh ∧
      Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh =
        some final ∧
      Cryptopals.MD4C6Ordered55.allC6LowTargets final ∧
      Cryptopals.MD4C6Ordered55.c6BitMet final (31#5) false ∧
      Cryptopals.MD4SecondRound55.secondPrefix final 6 =
        Cryptopals.MD4SecondRound55.secondPrefix block 6 := by
  obtain ⟨after28, beforeHigh, first, second, ranLow, lowTargets,
      prefixLow⟩ :=
    Cryptopals.MD4C6Ordered55.ready_run_c6_low_stages block shields
  have midReady := low_checked_preserves_high_ready block after28
    (28#5) true ready first
  have highReady := low_checked_preserves_high_ready after28 beforeHigh
    (29#5) false midReady second
  obtain ⟨final, ranHigh, highTarget, lowStill, prefixHigh⟩ :=
    Cryptopals.MD4C6HighOrdered55.ready_run_c6_high
      beforeHigh highReady lowTargets
  exact ⟨beforeHigh, final, ranLow, highReady, ranHigh, lowStill, highTarget,
    prefixHigh.trans prefixLow⟩

theorem ready_run_complete_c6 (block : Block)
    (shields : Cryptopals.MD4C6Ordered55.allC6LowShields block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    ∃ beforeHigh final,
      Cryptopals.MD4C6Ordered55.runC6LowChecked block = some beforeHigh ∧
      Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh =
        some final ∧
      Cryptopals.MD4C6Ordered55.allC6LowTargets final ∧
      Cryptopals.MD4C6Ordered55.c6BitMet final (31#5) false ∧
      Cryptopals.MD4SecondRound55.secondPrefix final 6 =
        Cryptopals.MD4SecondRound55.secondPrefix block 6 := by
  obtain ⟨beforeHigh, final, ranLow, _, ranHigh, lowStill,
    highTarget, samePrefix⟩ :=
    ready_run_complete_c6_with_ready block shields ready
  exact ⟨beforeHigh, final, ranLow, ranHigh, lowStill,
    highTarget, samePrefix⟩

end Cryptopals.MD4C6HighSource55
