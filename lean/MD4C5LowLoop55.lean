import MD4C5M6Fallback55

set_option autoImplicit false

namespace Cryptopals.MD4C5LowLoop55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4C5M6Fallback55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def target (block : Block) (index : Nat) : Prop :=
  (secondPrefix block 3)[1].getLsbD index =
    (secondPrefix block 2)[1].getLsbD index

instance (block : Block) (index : Nat) : Decidable (target block index) := by
  unfold target
  infer_instance

def guards (block : Block) (bit : BitVec 5) : Prop :=
  prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
    block[5] block[6] block[7] bit

instance (block : Block) (bit : BitVec 5) : Decidable (guards block bit) := by
  unfold guards prepared
  infer_instance

/-- Source-order skip, guarded edit, or rejected candidate for c5 bit 25. -/
def correct25Checked (block : Block) : Option Block :=
  if target block 25 then some block
  else if guards block (9 : BitVec 5) then
    some (correction block (9 : BitVec 5))
  else none

/-- The identical source branch for c5 bit 26 uses the next m5/m8/m9 bit. -/
def correct26Checked (block : Block) : Option Block :=
  if target block 26 then some block
  else if guards block (10 : BitVec 5) then
    some (correction block (10 : BitVec 5))
  else none

theorem correct25_output_meets_target (block final : Block)
    (accepted : correct25Checked block = some final) :
    target final 25 := by
  unfold correct25Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact met
  · cases accepted
    exact Cryptopals.MD4C5M6Fallback55.correction_meets_c5_bit25
      block ready (by simpa only [target] using met)

theorem correct26_output_meets_target (block final : Block)
    (accepted : correct26Checked block = some final) :
    target final 26 := by
  unfold correct26Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact met
  · cases accepted
    exact Cryptopals.MD4C5M6Fallback55.correction_meets_c5_bit26
      block ready (by simpa only [target] using met)

theorem correct25_accepts_ready (block : Block)
    (ready : guards block (9#5)) :
    ∃ final, correct25Checked block = some final := by
  by_cases met : target block 25
  · exact ⟨block, by simp [correct25Checked, met]⟩
  · exact ⟨correction block (9 : BitVec 5),
      by simp [correct25Checked, met, ready]⟩

theorem correct26_accepts_ready (block : Block)
    (ready : guards block (10#5)) :
    ∃ final, correct26Checked block = some final := by
  by_cases met : target block 26
  · exact ⟨block, by simp [correct26Checked, met]⟩
  · exact ⟨correction block (10 : BitVec 5),
      by simp [correct26Checked, met, ready]⟩

private theorem low17_bit16 (left right : Word)
    (same : left.setWidth 17 = right.setWidth 17) :
    left.getLsbD 16 = right.getLsbD 16 := by
  have bit := congrArg (fun word : BitVec 17 => word.getLsbD 16) same
  simpa using bit

private theorem sub_high_preserves_bit16 (value : Word) :
    (value - ((1 : Word) <<< 17)).getLsbD 16 =
      value.getLsbD 16 := by
  have zero : (((1 : Word) <<< 17).setWidth 17) = 0 := by decide +kernel
  have negZero : (-((1 : Word) <<< 17)).setWidth 17 = 0 := by
    rw [BitVec.setWidth_neg_of_le (by decide), zero]
    simp
  have low := BitVec.setWidth_add value (-((1 : Word) <<< 17))
    (i := 17) (by decide)
  simp only [negZero, add_zero] at low
  simpa [sub_eq_add_neg] using low17_bit16 _ _ low

theorem correction26_preserves_c5_bit25 (block : Block)
    (ready : guards block (10#5)) :
    (secondPrefix (correction block (10 : BitVec 5)) 3)[1].getLsbD 25 =
      (secondPrefix block 3)[1].getLsbD 25 := by
  rw [correction_c5_output block (10 : BitVec 5) ready,
    Cryptopals.MD4C5M8Correction55.original_c5_output]
  change (((secondPrefix block 2)[0] +
      majority (secondPrefix block 2)[1] (secondPrefix block 2)[2]
        (secondPrefix block 2)[3] +
       (block[8] - ((1 : Word) <<< 17)) + 0x5a827999).rotateLeft 9).getLsbD 25 =
    (((secondPrefix block 2)[0] +
      majority (secondPrefix block 2)[1] (secondPrefix block 2)[2]
         (secondPrefix block 2)[3] + block[8] + 0x5a827999).rotateLeft 9).getLsbD 25
  have rot (value : Word) :
      (value.rotateLeft 9).getLsbD 25 = value.getLsbD 16 := by simp
  rw [rot, rot]
  convert sub_high_preserves_bit16
    ((secondPrefix block 2)[0] +
      majority (secondPrefix block 2)[1] (secondPrefix block 2)[2]
        (secondPrefix block 2)[3] + block[8] + 0x5a827999) using 1
  simp [sub_eq_add_neg, add_assoc, add_comm, add_left_comm]

theorem correct26_preserves_target25 (block final : Block)
    (met : target block 25)
    (accepted : correct26Checked block = some final) :
    target final 25 := by
  unfold correct26Checked at accepted
  split_ifs at accepted with same ready
  · cases accepted
    exact met
  · cases accepted
    unfold target at met ⊢
    rw [correction26_preserves_c5_bit25 block ready,
      correction_preserves_through_d5 block (10 : BitVec 5) ready]
    exact met

/-- Successful sequential branches meet both low c5 targets. The guard for
    the second branch is tested on its actual input, after the first edit. -/
def runLowChecked (block : Block) : Option Block := do
  let after25 ← correct25Checked block
  correct26Checked after25

theorem sequential_outputs_meet_targets (block after25 final : Block)
    (first : correct25Checked block = some after25)
    (second : correct26Checked after25 = some final) :
    target final 25 ∧ target final 26 := by
  exact ⟨correct26_preserves_target25 after25 final
    (correct25_output_meets_target block after25 first) second,
    correct26_output_meets_target after25 final second⟩

private theorem add_bit16_preserves_clear_bit17 (value : Word)
    (low : value &&& ((1 : Word) <<< 16) = 0)
    (high : value &&& ((1 : Word) <<< 17) = 0) :
    (value + ((1 : Word) <<< 16)) &&& ((1 : Word) <<< 17) = 0 := by
  have highBit : value.getLsbD 17 = false := by
    have h := congrArg (fun word : Word => word.getLsbD 17) high
    simpa [BitVec.getLsbD_and] using h
  have nextBit : (value + ((1 : Word) <<< 16)).getLsbD 17 = false := by
    rw [BitVec.getLsbD_add (by decide) value ((1 : Word) <<< 16)]
    rw [BitVec.carry_of_and_eq_zero low]
    simp only [highBit]
    decide
  change (value + BitVec.twoPow 32 16) &&& BitVec.twoPow 32 17 = 0
  rw [BitVec.and_twoPow]
  have maskEq : ((1 : Word) <<< 16) = BitVec.twoPow 32 16 := by decide +kernel
  rw [maskEq] at nextBit
  rw [nextBit]
  rfl

theorem correction25_preserves_guard26 (block : Block)
    (ready25 : guards block (9#5))
    (ready26 : guards block (10#5)) :
    guards (correction block (9#5)) (10#5) := by
  unfold guards prepared at ready25 ready26 ⊢
  rw [correction_prefix5 block (9#5),
    correction_word5 block (9#5),
    correction_word6 block (9#5),
    correction_other_word block (9#5) ⟨7, by decide⟩ (by decide)]
  dsimp only at ready25 ready26 ⊢
  dsimp only [correctionWord6] at ⊢
  rw [repaired_c2
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[0]
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[2]
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[3]
    block[5] block[6] (9#5)]
  rw [Cryptopals.MD4C5M5Correction55.first_step_m5_increment
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[0]
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[2]
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[3]
    block[5] (9#5) ready25.1]
  rw [Cryptopals.MD4C5M5Correction55.b2_unchanged
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[2]
    (forwardFirst (firstRoundPrefix Cryptopals.MD4.initial block 5)[3]
      (forwardFirst (firstRoundPrefix Cryptopals.MD4.initial block 5)[0]
        (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
        (firstRoundPrefix Cryptopals.MD4.initial block 5)[2]
        (firstRoundPrefix Cryptopals.MD4.initial block 5)[3]
        block[5] 7)
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[2]
      block[6] 11)
    (forwardFirst (firstRoundPrefix Cryptopals.MD4.initial block 5)[0]
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[2]
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[3]
      block[5] 7)
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
    block[7] (Cryptopals.MD4C5M5Correction55.stateMask (9#5))
    ready25.1 ready25.2.1]
  refine ⟨?_, ready26.2.1, ready26.2.2⟩
  have low := ready25.1
  have high := ready26.1
  simp only [Cryptopals.MD4C5M5Correction55.stateMask] at low high ⊢
  simpa using add_bit16_preserves_clear_bit17 _ low high

theorem correct25_retains_guard26 (block after25 : Block)
    (ready26 : guards block (10#5))
    (accepted : correct25Checked block = some after25) :
    guards after25 (10#5) := by
  unfold correct25Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact ready26
  · cases accepted
    exact correction25_preserves_guard26 block ready ready26

theorem initially_ready_low_branches_succeed (block : Block)
    (ready25 : guards block (9#5))
    (ready26 : guards block (10#5)) :
    ∃ after25 final,
      correct25Checked block = some after25 ∧
      correct26Checked after25 = some final ∧
      target final 25 ∧ target final 26 := by
  obtain ⟨after25, first⟩ := correct25_accepts_ready block ready25
  have later := correct25_retains_guard26 block after25
    ready26 first
  obtain ⟨final, second⟩ := correct26_accepts_ready after25 later
  have both := sequential_outputs_meet_targets block after25 final
    first second
  exact ⟨after25, final, first, second, both⟩

end Cryptopals.MD4C5LowLoop55
