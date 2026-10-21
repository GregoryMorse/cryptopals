import MD4B5GuardTransport55

set_option autoImplicit false

namespace Cryptopals.MD4B5Ordered55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def b5Bit28Met (block : Block) : Prop :=
  (secondPrefix block 4)[1].getLsbD 28 =
    (secondPrefix block 3)[1].getLsbD 28

instance (block : Block) : Decidable (b5Bit28Met block) := by
  unfold b5Bit28Met
  infer_instance

instance (block : Block) :
    Decidable (Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block) := by
  unfold Cryptopals.MD4B5M10Bit28Correction55.m10Guards28
  infer_instance

/-- Source order starts with zero-based b5 bit 28. A correct bit is skipped;
    an incorrect bit receives the guarded m10/m12/m14 correction; a missing
    selector guard rejects the candidate. -/
def correct28Checked (block : Block) : Option Block :=
  if b5Bit28Met block then some block
  else if Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block then
    some (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block)
  else none

theorem correction28_preserves_c5 (block : Block)
    (guards : Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block) :
    secondPrefix
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) 3 =
        secondPrefix block 3 := by
  exact second_prefix_eq_of_same_first_and_words _ block 3
    (Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_rejoins_first_round
      block guards)
    (fun step bound =>
      (Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_preserves_first_three_second_words
        block step bound).symm)

theorem correction28_c3_trace (block : Block)
    (guards : Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) 11)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] +
      Cryptopals.MD4B5M10Bit28Correction55.mask15 := by
  have prior :=
    Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_preserves_prefix10
      block
  have w10 := Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_word
    block ⟨10, by decide⟩
  unfold Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 at guards
  obtain ⟨c3Zero, _, _, _⟩ := guards
  rw [← Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
    ← Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
    prior]
  have w10Exact :
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block)[10] =
        block[10] + ((1 : Word) <<< 4) := by
    simpa using w10
  rw [w10Exact]
  simpa only [Cryptopals.MD4B5M10Correction55.localC3] using
    Cryptopals.MD4B5M10Bit28Correction55.c3_increment_from_m10_bit28
      _ _ _ _ block[10] c3Zero

theorem correction28_b3_trace (block : Block)
    (guards : Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) 12)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] := by
  have prior :=
    Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_preserves_prefix10
      block
  have w10 :
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block)[10] =
        block[10] + ((1 : Word) <<< 4) := by
    simpa using Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_word
      block ⟨10, by decide⟩
  have w11 :
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block)[11] =
        block[11] := by
    simpa using Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_word
      block ⟨11, by decide⟩
  unfold Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 at guards
  obtain ⟨c3Zero, equal, _, _⟩ := guards
  rw [← Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    ← Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    prior, w10, w11]
  simp only [Cryptopals.MD4B5M10Correction55.localB3,
    Cryptopals.MD4B5M10Correction55.localC3]
  rw [Cryptopals.MD4B5M10Bit28Correction55.c3_increment_from_m10_bit28
    _ _ _ _ block[10] c3Zero]
  exact Cryptopals.MD4B5M10Bit28Correction55.b3_shielded_bit28
    _ _ _ _ _ c3Zero equal

private theorem rejoin_preserves_a4_d4 (before after : Block)
    (same : firstRoundPrefix Cryptopals.MD4.initial after 16 =
      firstRoundPrefix Cryptopals.MD4.initial before 16) :
    (firstRoundPrefix Cryptopals.MD4.initial after 13)[1] =
        (firstRoundPrefix Cryptopals.MD4.initial before 13)[1] ∧
      (firstRoundPrefix Cryptopals.MD4.initial after 14)[1] =
        (firstRoundPrefix Cryptopals.MD4.initial before 14)[1] := by
  have a4 := congrArg (fun state : Cryptopals.MD4.State => state[0]) same
  have d4 := congrArg (fun state : Cryptopals.MD4.State => state[3]) same
  have get0 (block : Block) :
      (firstRoundPrefix Cryptopals.MD4.initial block 16)[0] =
        (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] := by
    have h16 := congrArg (fun state : Cryptopals.MD4.State => state[0])
      (Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 15)
    have h15 := congrArg (fun state : Cryptopals.MD4.State => state[3])
      (Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 14)
    have shift0 (state : Cryptopals.MD4.State) (output : Word) :
        (Cryptopals.MD4StateShift55.shiftState state output)[0] =
          state[3] := by rfl
    have shift3 (state : Cryptopals.MD4.State) (output : Word) :
        (Cryptopals.MD4StateShift55.shiftState state output)[3] =
          state[2] := by rfl
    have e16 : (firstRoundPrefix Cryptopals.MD4.initial block 16)[0] =
        (firstRoundPrefix Cryptopals.MD4.initial block 15)[3] := by
      simpa only [shift0] using h16
    have e15 : (firstRoundPrefix Cryptopals.MD4.initial block 15)[3] =
        (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] := by
      simpa only [shift3] using h15
    exact e16.trans e15
  have get3 (block : Block) :
      (firstRoundPrefix Cryptopals.MD4.initial block 16)[3] =
        (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] := by
    have h16 := congrArg (fun state : Cryptopals.MD4.State => state[3])
      (Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 15)
    have h15 := congrArg (fun state : Cryptopals.MD4.State => state[2])
      (Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 14)
    have shift3 (state : Cryptopals.MD4.State) (output : Word) :
        (Cryptopals.MD4StateShift55.shiftState state output)[3] =
          state[2] := by rfl
    have shift2 (state : Cryptopals.MD4.State) (output : Word) :
        (Cryptopals.MD4StateShift55.shiftState state output)[2] =
          state[1] := by rfl
    have e16 : (firstRoundPrefix Cryptopals.MD4.initial block 16)[3] =
        (firstRoundPrefix Cryptopals.MD4.initial block 15)[2] := by
      simpa only [shift3] using h16
    have e15 : (firstRoundPrefix Cryptopals.MD4.initial block 15)[2] =
        (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] := by
      simpa only [shift2] using h15
    exact e16.trans e15
  have shift (block : Block) :
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] =
        (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] := by
    have h := congrArg (fun state : Cryptopals.MD4.State => state[2])
      (Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 13)
    have shiftGet2 (state : Cryptopals.MD4.State) (output : Word) :
        (Cryptopals.MD4StateShift55.shiftState state output)[2] =
          state[1] := by rfl
    simpa only [shiftGet2] using h
  constructor
  · calc
      _ = (firstRoundPrefix Cryptopals.MD4.initial after 14)[2] :=
        (shift after).symm
      _ = (firstRoundPrefix Cryptopals.MD4.initial after 16)[0] :=
        (get0 after).symm
      _ = (firstRoundPrefix Cryptopals.MD4.initial before 16)[0] := a4
      _ = (firstRoundPrefix Cryptopals.MD4.initial before 14)[2] :=
        get0 before
      _ = _ := shift before
  · calc
      _ = (firstRoundPrefix Cryptopals.MD4.initial after 16)[3] :=
        (get3 after).symm
      _ = (firstRoundPrefix Cryptopals.MD4.initial before 16)[3] := d4
      _ = _ := get3 before

theorem correction28_preserves_c3_later_selector (block : Block)
    (guards : Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block)
    (index : Nat) (later : index = 16 ∨ index = 18) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) 11)[1]
        &&& Cryptopals.MD4TargetBits55.bit index =
      (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
        &&& Cryptopals.MD4TargetBits55.bit index := by
  let c3 := (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
  have zero : c3 &&& Cryptopals.MD4B5M10Bit28Correction55.mask15 = 0 := by
    have h := guards.1
    rw [Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace] at h
    exact h
  rw [correction28_c3_trace block guards]
  rw [Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor c3
    Cryptopals.MD4B5M10Bit28Correction55.mask15 zero]
  have disjoint : Cryptopals.MD4TargetBits55.bit index &&&
      Cryptopals.MD4B5M10Bit28Correction55.mask15 = 0 := by
    rcases later with rfl | rfl <;> decide +kernel
  rw [BitVec.and_comm (c3 ^^^ Cryptopals.MD4B5M10Bit28Correction55.mask15)
    (Cryptopals.MD4TargetBits55.bit index),
    Cryptopals.MD4NaitoThird55.mask_and_xor_distrib, disjoint]
  simpa using BitVec.and_comm (Cryptopals.MD4TargetBits55.bit index) c3

theorem later_guards_of_trace (before after : Block)
    (samePrior : firstRoundPrefix Cryptopals.MD4.initial after 10 =
      firstRoundPrefix Cryptopals.MD4.initial before 10)
    (sameC16 : (firstRoundPrefix Cryptopals.MD4.initial after 11)[1] &&&
      Cryptopals.MD4TargetBits55.bit 16 =
      (firstRoundPrefix Cryptopals.MD4.initial before 11)[1] &&&
        Cryptopals.MD4TargetBits55.bit 16)
    (sameC18 : (firstRoundPrefix Cryptopals.MD4.initial after 11)[1] &&&
      Cryptopals.MD4TargetBits55.bit 18 =
      (firstRoundPrefix Cryptopals.MD4.initial before 11)[1] &&&
        Cryptopals.MD4TargetBits55.bit 18)
    (sameB3 : (firstRoundPrefix Cryptopals.MD4.initial after 12)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 12)[1])
    (sameA4 : (firstRoundPrefix Cryptopals.MD4.initial after 13)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 13)[1])
    (sameD4 : (firstRoundPrefix Cryptopals.MD4.initial after 14)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 14)[1])
    (ready : Cryptopals.MD4B5GuardTransport55.allGuards before) :
    Cryptopals.MD4B5M11Production55.m11Guards after ∧
      Cryptopals.MD4B5M10Correction55.m10Guards after := by
  obtain ⟨_, g29, g31⟩ :=
    (Cryptopals.MD4B5GuardTransport55.all_guards_iff_trace before).1 ready
  rcases g29 with ⟨b3Zero, c3Set, d3Zero, a4Zero, d4Set⟩
  rcases g31 with ⟨c3Zero, d3A3, b3Set, a4Set⟩
  have d3Eq := congrArg (fun state : Cryptopals.MD4.State => state[1])
    samePrior
  have a3Eq := congrArg (fun state : Cryptopals.MD4.State => state[2])
    samePrior
  constructor
  · unfold Cryptopals.MD4B5M11Production55.m11Guards
    dsimp only
    rw [Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
      Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
      Cryptopals.MD4B5FirstRoundBridge55.local_a4_trace,
      Cryptopals.MD4B5FirstRoundBridge55.local_d4_trace]
    exact ⟨by rw [sameB3]; exact b3Zero,
      by
        change (firstRoundPrefix Cryptopals.MD4.initial after 11)[1] &&&
          Cryptopals.MD4TargetBits55.bit 16 =
            Cryptopals.MD4TargetBits55.bit 16
        rw [sameC16]
        exact c3Set,
      by rw [d3Eq]; exact d3Zero,
      by rw [sameA4]; exact a4Zero,
      by rw [sameD4]; exact d4Set⟩
  · unfold Cryptopals.MD4B5M10Correction55.m10Guards
    dsimp only
    rw [Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
      Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
      Cryptopals.MD4B5FirstRoundBridge55.local_a4_trace]
    exact ⟨by
        change (firstRoundPrefix Cryptopals.MD4.initial after 11)[1] &&&
          Cryptopals.MD4TargetBits55.bit 18 = 0
        rw [sameC18]
        exact c3Zero,
      by rw [d3Eq, a3Eq]; exact d3A3,
      by rw [sameB3]; exact b3Set,
      by rw [sameA4]; exact a4Set⟩

theorem correction28_preserves_later_guards (block : Block)
    (ready : Cryptopals.MD4B5GuardTransport55.allGuards block) :
    Cryptopals.MD4B5M11Production55.m11Guards
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) ∧
    Cryptopals.MD4B5M10Correction55.m10Guards
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) := by
  let after := Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block
  have hPrefix :=
    Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_preserves_prefix10
      block
  have b3 := correction28_b3_trace block ready.1
  obtain ⟨a4, d4⟩ := rejoin_preserves_a4_d4 block after
    (Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_rejoins_first_round
      block ready.1)
  have c16 := correction28_preserves_c3_later_selector block ready.1 16
    (Or.inl rfl)
  have c18 := correction28_preserves_c3_later_selector block ready.1 18
    (Or.inr rfl)
  exact later_guards_of_trace block after hPrefix c16 c18 b3 a4 d4 ready

theorem correction28_meets_target (block : Block)
    (guards : Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block)
    (missing : ¬ b5Bit28Met block) :
    b5Bit28Met
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) := by
  unfold b5Bit28Met at missing ⊢
  rw [congrArg (fun state : Cryptopals.MD4.State => state[1])
    (correction28_preserves_c5 block guards)]
  rw [Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_flips_b5_bit28
    block guards]
  cases left : (secondPrefix block 4)[1].getLsbD 28 <;>
    cases right : (secondPrefix block 3)[1].getLsbD 28 <;>
    simp_all

theorem correct28_checked_meets_target (block final : Block)
    (accepted : correct28Checked block = some final) :
    b5Bit28Met final := by
  unfold correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact met
  · cases accepted
    exact correction28_meets_target block guards met

theorem correct28_accepts_ready (block : Block)
    (guards : Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block) :
    ∃ final, correct28Checked block = some final := by
  by_cases met : b5Bit28Met block
  · exact ⟨block, by simp [correct28Checked, met]⟩
  · exact ⟨Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block,
      by simp [correct28Checked, met, guards]⟩

theorem correct28_checked_preserves_through_c5 (block final : Block)
    (accepted : correct28Checked block = some final) :
    secondPrefix final 3 = secondPrefix block 3 := by
  unfold correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    rfl
  · cases accepted
    exact correction28_preserves_c5 block guards

theorem correct28_checked_preserves_later_guards (block final : Block)
    (ready : Cryptopals.MD4B5GuardTransport55.allGuards block)
    (accepted : correct28Checked block = some final) :
    Cryptopals.MD4B5M11Production55.m11Guards final ∧
      Cryptopals.MD4B5M10Correction55.m10Guards final := by
  unfold correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact ready.2
  · cases accepted
    exact correction28_preserves_later_guards block ready

def b5Bit29Met (block : Block) : Prop :=
  (secondPrefix block 4)[1].getLsbD 29 = true

instance (block : Block) : Decidable (b5Bit29Met block) := by
  unfold b5Bit29Met
  infer_instance

instance (block : Block) :
    Decidable (Cryptopals.MD4B5M11Production55.m11Guards block) := by
  unfold Cryptopals.MD4B5M11Production55.m11Guards
  infer_instance

/-- The second source branch is a skip, guarded m11/m12/m15 correction, or
    rejection. It observes the b5 value after any bit-28 correction. -/
def correct29Checked (block : Block) : Option Block :=
  if b5Bit29Met block then some block
  else if Cryptopals.MD4B5M11Production55.m11Guards block then
    some (Cryptopals.MD4B5M11Production55.m11Correction block)
  else none

theorem correction29_preserves_c5 (block : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block) :
    secondPrefix (Cryptopals.MD4B5M11Production55.m11Correction block) 3 =
      secondPrefix block 3 := by
  exact second_prefix_eq_of_same_first_and_words _ block 3
    (Cryptopals.MD4B5M11Production55.m11_correction_rejoins_first_round
      block guards)
    (fun step bound =>
      (Cryptopals.MD4B5M11Production55.m11_correction_preserves_first_three_second_words
        block step bound).symm)

theorem correction29_meets_target (block : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block)
    (missing : ¬ b5Bit29Met block) :
    b5Bit29Met (Cryptopals.MD4B5M11Production55.m11Correction block) := by
  unfold b5Bit29Met at missing ⊢
  rw [Cryptopals.MD4B5M11Production55.m11_correction_flips_b5_bit29
    block guards]
  cases h : (secondPrefix block 4)[1].getLsbD 29 <;> simp_all

theorem correct29_checked_meets_target (block final : Block)
    (accepted : correct29Checked block = some final) :
    b5Bit29Met final := by
  unfold correct29Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact met
  · cases accepted
    exact correction29_meets_target block guards met

theorem correct29_accepts_ready (block : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block) :
    ∃ final, correct29Checked block = some final := by
  by_cases met : b5Bit29Met block
  · exact ⟨block, by simp [correct29Checked, met]⟩
  · exact ⟨Cryptopals.MD4B5M11Production55.m11Correction block,
      by simp [correct29Checked, met, guards]⟩

theorem correct29_checked_preserves_through_c5 (block final : Block)
    (accepted : correct29Checked block = some final) :
    secondPrefix final 3 = secondPrefix block 3 := by
  unfold correct29Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    rfl
  · cases accepted
    exact correction29_preserves_c5 block guards

private theorem bit15_of_same_low16 (left right : Word)
    (same : left.setWidth 16 = right.setWidth 16) :
    left.getLsbD 15 = right.getLsbD 15 := by
  have bit := congrArg (fun word : BitVec 16 => word.getLsbD 15) same
  simpa using bit

private theorem bit15_sub_high (value delta : Word)
    (zero : delta.setWidth 16 = 0) :
    (value - delta).getLsbD 15 = value.getLsbD 15 := by
  have negZero : (-delta).setWidth 16 = 0 := by
    rw [BitVec.setWidth_neg_of_le (by decide), zero]
    simp
  have low := BitVec.setWidth_add value (-delta) (i := 16) (by decide)
  simp only [negZero, add_zero] at low
  simpa only [sub_eq_add_neg] using bit15_of_same_low16 _ _ low

theorem forward_b5_sub16_preserves_bit28 (a b c d word : Word) :
    (forwardSecond a b c d
      (word - Cryptopals.MD4B5BitCorrection55.mask16) 13).getLsbD 28 =
      (forwardSecond a b c d word 13).getLsbD 28 := by
  let delta := Cryptopals.MD4B5BitCorrection55.mask16
  let preimage := a + majority b c d + word + 0x5a827999
  have shifted : a + majority b c d + (word - delta) + 0x5a827999 =
      preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 13).getLsbD 28 =
    ((a + majority b c d + word + 0x5a827999).rotateLeft 13).getLsbD 28
  rw [shifted,
    Cryptopals.MD4B5M10Bit28Correction55.rotate13_bit28,
    Cryptopals.MD4B5M10Bit28Correction55.rotate13_bit28]
  exact bit15_sub_high preimage delta (by decide +kernel)

theorem b5_bit28_of_shared_c5 (before after : Block)
    (shared : secondPrefix after 3 = secondPrefix before 3)
    (delta : after[12] = before[12] -
      Cryptopals.MD4B5BitCorrection55.mask16) :
    (secondPrefix after 4)[1].getLsbD 28 =
      (secondPrefix before 4)[1].getLsbD 28 := by
  have afterB5 : (secondPrefix after 4)[1] =
      forwardSecond (secondPrefix after 3)[0] (secondPrefix after 3)[1]
        (secondPrefix after 3)[2] (secondPrefix after 3)[3] after[12] 13 := by
    change (Cryptopals.MD4.roundStep (secondPrefix after 3) 1 3 after)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix after 3) after 3
  have beforeB5 : (secondPrefix before 4)[1] =
      forwardSecond (secondPrefix before 3)[0] (secondPrefix before 3)[1]
        (secondPrefix before 3)[2] (secondPrefix before 3)[3] before[12] 13 := by
    change (Cryptopals.MD4.roundStep (secondPrefix before 3) 1 3 before)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix before 3) before 3
  rw [afterB5, beforeB5, shared, delta]
  exact forward_b5_sub16_preserves_bit28 _ _ _ _ _

theorem correction29_preserves_bit28 (block : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block) :
    (secondPrefix (Cryptopals.MD4B5M11Production55.m11Correction block) 4)[1].getLsbD 28 =
      (secondPrefix block 4)[1].getLsbD 28 := by
  have delta :
      (Cryptopals.MD4B5M11Production55.m11Correction block)[12] =
        block[12] - Cryptopals.MD4B5BitCorrection55.mask16 := by
    simpa using Cryptopals.MD4B5M11Production55.m11_correction_word
      block ⟨12, by decide⟩
  exact b5_bit28_of_shared_c5 block _
    (correction29_preserves_c5 block guards) delta

theorem correction29_preserves_bit28_target (block : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block)
    (met : b5Bit28Met block) :
    b5Bit28Met (Cryptopals.MD4B5M11Production55.m11Correction block) := by
  unfold b5Bit28Met at met ⊢
  rw [correction29_preserves_bit28 block guards,
    congrArg (fun state : Cryptopals.MD4.State => state[1])
      (correction29_preserves_c5 block guards)]
  exact met

theorem correct29_checked_preserves_bit28_target (block final : Block)
    (met : b5Bit28Met block)
    (accepted : correct29Checked block = some final) :
    b5Bit28Met final := by
  unfold correct29Checked at accepted
  split_ifs at accepted with already guards
  · cases accepted
    exact met
  · cases accepted
    exact correction29_preserves_bit28_target block guards met

theorem correction29_c3_trace (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M11Production55.m11Correction block) 11)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] := by
  rw [← Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
    ← Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
    Cryptopals.MD4B5M11Production55.m11_correction_preserves_prefix10]
  have w10 : (Cryptopals.MD4B5M11Production55.m11Correction block)[10] =
      block[10] := by
    simpa using Cryptopals.MD4B5M11Production55.m11_correction_word
      block ⟨10, by decide⟩
  rw [w10]

theorem correction29_b3_trace (block : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M11Production55.m11Correction block) 12)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] +
        Cryptopals.MD4B5BitCorrection55.mask16 := by
  have prior :=
    Cryptopals.MD4B5M11Production55.m11_correction_preserves_prefix10 block
  have w10 : (Cryptopals.MD4B5M11Production55.m11Correction block)[10] =
      block[10] := by
    simpa using Cryptopals.MD4B5M11Production55.m11_correction_word
      block ⟨10, by decide⟩
  have w11 : (Cryptopals.MD4B5M11Production55.m11Correction block)[11] =
      block[11] + ((1 : Word) <<< 29) := by
    simpa using Cryptopals.MD4B5M11Production55.m11_correction_word
      block ⟨11, by decide⟩
  have b3Zero := guards.1
  rw [← Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    ← Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    prior, w10, w11]
  simp only [Cryptopals.MD4B5M10Correction55.localB3]
  simpa only using Cryptopals.MD4B5M11Production55.b3_increment_from_m11
    _ _ _ _ block[11] b3Zero

theorem correction29_preserves_b3_high_selector (block : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M11Production55.m11Correction block) 12)[1] &&&
        Cryptopals.MD4TargetBits55.bit 18 =
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
        Cryptopals.MD4TargetBits55.bit 18 := by
  let b3 := (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
  have zero : b3 &&& Cryptopals.MD4B5BitCorrection55.mask16 = 0 := by
    have h := guards.1
    rw [Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace] at h
    exact h
  rw [correction29_b3_trace block guards]
  rw [Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor b3
    Cryptopals.MD4B5BitCorrection55.mask16 zero]
  have disjoint : Cryptopals.MD4TargetBits55.bit 18 &&&
      Cryptopals.MD4B5BitCorrection55.mask16 = 0 := by decide +kernel
  rw [BitVec.and_comm (b3 ^^^ Cryptopals.MD4B5BitCorrection55.mask16)
    (Cryptopals.MD4TargetBits55.bit 18),
    Cryptopals.MD4NaitoThird55.mask_and_xor_distrib, disjoint]
  simpa using BitVec.and_comm (Cryptopals.MD4TargetBits55.bit 18) b3

theorem correction29_preserves_high_guard (block : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block)
    (high : Cryptopals.MD4B5M10Correction55.m10Guards block) :
    Cryptopals.MD4B5M10Correction55.m10Guards
      (Cryptopals.MD4B5M11Production55.m11Correction block) := by
  let after := Cryptopals.MD4B5M11Production55.m11Correction block
  have hPrefix :=
    Cryptopals.MD4B5M11Production55.m11_correction_preserves_prefix10 block
  have c3 := correction29_c3_trace block
  have b3 := correction29_preserves_b3_high_selector block guards
  have a4 := (rejoin_preserves_a4_d4 block after
    (Cryptopals.MD4B5M11Production55.m11_correction_rejoins_first_round
      block guards)).1
  unfold Cryptopals.MD4B5M10Correction55.m10Guards at high ⊢
  dsimp only at high ⊢
  rw [Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
    Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    Cryptopals.MD4B5FirstRoundBridge55.local_a4_trace] at high
  obtain ⟨c3Zero, d3A3, b3Set, a4Set⟩ := high
  rw [Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
    Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    Cryptopals.MD4B5FirstRoundBridge55.local_a4_trace]
  have d3Eq := congrArg (fun state : Cryptopals.MD4.State => state[1]) hPrefix
  have a3Eq := congrArg (fun state : Cryptopals.MD4.State => state[2]) hPrefix
  exact ⟨by rw [c3]; exact c3Zero,
    by rw [d3Eq, a3Eq]; exact d3A3,
    by
      change (firstRoundPrefix Cryptopals.MD4.initial after 12)[1] &&&
        Cryptopals.MD4TargetBits55.bit 18 =
          Cryptopals.MD4TargetBits55.bit 18
      rw [b3]
      exact b3Set,
    by rw [a4]; exact a4Set⟩

theorem correct29_checked_preserves_high_guard (block final : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block)
    (high : Cryptopals.MD4B5M10Correction55.m10Guards block)
    (accepted : correct29Checked block = some final) :
    Cryptopals.MD4B5M10Correction55.m10Guards final := by
  unfold correct29Checked at accepted
  split_ifs at accepted
  · cases accepted
    exact high
  · cases accepted
    exact correction29_preserves_high_guard block guards high

private theorem bit_of_same_low17 (left right : Word) (index : Nat)
    (within : index < 17)
    (same : left.setWidth 17 = right.setWidth 17) :
    left.getLsbD index = right.getLsbD index := by
  have bit := congrArg (fun word : BitVec 17 => word.getLsbD index) same
  simpa [BitVec.getLsbD_setWidth, within] using bit

private theorem bit_sub18_low (value : Word) (index : Nat)
    (within : index < 17) :
    (value - Cryptopals.MD4B5BitCorrection55.mask18).getLsbD index =
      value.getLsbD index := by
  let delta := Cryptopals.MD4B5BitCorrection55.mask18
  have zero : delta.setWidth 17 = 0 := by decide +kernel
  have negZero : (-delta).setWidth 17 = 0 := by
    rw [BitVec.setWidth_neg_of_le (by decide), zero]
    simp
  have low := BitVec.setWidth_add value (-delta) (i := 17) (by decide)
  simp only [negZero, add_zero] at low
  simpa only [sub_eq_add_neg] using bit_of_same_low17 _ _ index within low

private theorem forward_b5_sub18_preserves_lower_bits
    (a b c d word : Word) (index : Nat)
    (lower : index = 28 ∨ index = 29) :
    (forwardSecond a b c d
      (word - Cryptopals.MD4B5BitCorrection55.mask18) 13).getLsbD index =
      (forwardSecond a b c d word 13).getLsbD index := by
  let delta := Cryptopals.MD4B5BitCorrection55.mask18
  let preimage := a + majority b c d + word + 0x5a827999
  have shifted : a + majority b c d + (word - delta) + 0x5a827999 =
      preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 13).getLsbD index =
    ((a + majority b c d + word + 0x5a827999).rotateLeft 13).getLsbD index
  rw [shifted]
  rcases lower with rfl | rfl
  · rw [Cryptopals.MD4B5M10Bit28Correction55.rotate13_bit28,
      Cryptopals.MD4B5M10Bit28Correction55.rotate13_bit28]
    exact bit_sub18_low preimage 15 (by decide)
  · rw [Cryptopals.MD4B5BitCorrection55.rotate13_bit29,
      Cryptopals.MD4B5BitCorrection55.rotate13_bit29]
    exact bit_sub18_low preimage 16 (by decide)

theorem b5_lower_of_shared_c5 (before after : Block)
    (shared : secondPrefix after 3 = secondPrefix before 3)
    (delta : after[12] = before[12] -
      Cryptopals.MD4B5BitCorrection55.mask18)
    (index : Nat) (lower : index = 28 ∨ index = 29) :
    (secondPrefix after 4)[1].getLsbD index =
      (secondPrefix before 4)[1].getLsbD index := by
  have afterB5 : (secondPrefix after 4)[1] =
      forwardSecond (secondPrefix after 3)[0] (secondPrefix after 3)[1]
        (secondPrefix after 3)[2] (secondPrefix after 3)[3] after[12] 13 := by
    change (Cryptopals.MD4.roundStep (secondPrefix after 3) 1 3 after)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix after 3) after 3
  have beforeB5 : (secondPrefix before 4)[1] =
      forwardSecond (secondPrefix before 3)[0] (secondPrefix before 3)[1]
        (secondPrefix before 3)[2] (secondPrefix before 3)[3] before[12] 13 := by
    change (Cryptopals.MD4.roundStep (secondPrefix before 3) 1 3 before)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix before 3) before 3
  rw [afterB5, beforeB5, shared, delta]
  exact forward_b5_sub18_preserves_lower_bits _ _ _ _ _ index lower

def b5Bit31Met (block : Block) : Prop :=
  (secondPrefix block 4)[1].getLsbD 31 = false

instance (block : Block) : Decidable (b5Bit31Met block) := by
  unfold b5Bit31Met
  infer_instance

instance (block : Block) :
    Decidable (Cryptopals.MD4B5M10Correction55.m10Guards block) := by
  unfold Cryptopals.MD4B5M10Correction55.m10Guards
  infer_instance

/-- The final source branch applies the guarded m10/m12/m14 high-bit
    correction to the block produced by the bit-29 branch. -/
def correct31Checked (block : Block) : Option Block :=
  if b5Bit31Met block then some block
  else if Cryptopals.MD4B5M10Correction55.m10Guards block then
    some (Cryptopals.MD4B5M10Correction55.m10Correction block)
  else none

theorem correction31_preserves_c5 (block : Block)
    (guards : Cryptopals.MD4B5M10Correction55.m10Guards block) :
    secondPrefix (Cryptopals.MD4B5M10Correction55.m10Correction block) 3 =
      secondPrefix block 3 := by
  exact second_prefix_eq_of_same_first_and_words _ block 3
    (Cryptopals.MD4B5M10Correction55.m10_correction_rejoins_first_round
      block guards)
    (fun step bound =>
      (Cryptopals.MD4B5M10Correction55.m10_correction_preserves_first_three_second_words
        block step bound).symm)

theorem correction31_preserves_lower_bits (block : Block)
    (guards : Cryptopals.MD4B5M10Correction55.m10Guards block)
    (index : Nat) (lower : index = 28 ∨ index = 29) :
    (secondPrefix (Cryptopals.MD4B5M10Correction55.m10Correction block) 4)[1].getLsbD index =
      (secondPrefix block 4)[1].getLsbD index := by
  have delta :
      (Cryptopals.MD4B5M10Correction55.m10Correction block)[12] =
        block[12] - Cryptopals.MD4B5BitCorrection55.mask18 := by
    simpa using Cryptopals.MD4B5M10Correction55.m10_correction_word
      block ⟨12, by decide⟩
  exact b5_lower_of_shared_c5 block _
    (correction31_preserves_c5 block guards) delta index lower

theorem correction31_meets_target (block : Block)
    (guards : Cryptopals.MD4B5M10Correction55.m10Guards block)
    (missing : ¬ b5Bit31Met block) :
    b5Bit31Met (Cryptopals.MD4B5M10Correction55.m10Correction block) := by
  unfold b5Bit31Met at missing ⊢
  rw [Cryptopals.MD4B5M10Correction55.m10_correction_flips_b5_high_bit
    block guards]
  cases h : (secondPrefix block 4)[1].getLsbD 31 <;> simp_all

theorem correct31_checked_meets_target (block final : Block)
    (accepted : correct31Checked block = some final) :
    b5Bit31Met final := by
  unfold correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact met
  · cases accepted
    exact correction31_meets_target block guards met

theorem correct31_accepts_ready (block : Block)
    (guards : Cryptopals.MD4B5M10Correction55.m10Guards block) :
    ∃ final, correct31Checked block = some final := by
  by_cases met : b5Bit31Met block
  · exact ⟨block, by simp [correct31Checked, met]⟩
  · exact ⟨Cryptopals.MD4B5M10Correction55.m10Correction block,
      by simp [correct31Checked, met, guards]⟩

theorem correct31_checked_preserves_through_c5 (block final : Block)
    (accepted : correct31Checked block = some final) :
    secondPrefix final 3 = secondPrefix block 3 := by
  unfold correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    rfl
  · cases accepted
    exact correction31_preserves_c5 block guards

theorem correct31_checked_preserves_lower_bits (block final : Block)
    (accepted : correct31Checked block = some final)
    (index : Nat) (lower : index = 28 ∨ index = 29) :
    (secondPrefix final 4)[1].getLsbD index =
      (secondPrefix block 4)[1].getLsbD index := by
  unfold correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    rfl
  · cases accepted
    exact correction31_preserves_lower_bits block guards index lower

end Cryptopals.MD4B5Ordered55
