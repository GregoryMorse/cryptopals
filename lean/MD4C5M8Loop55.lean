import MD4C5M8Correction55
import MD4D5HighLoop55

set_option autoImplicit false

namespace Cryptopals.MD4C5M8Loop55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4C5M8Correction55

abbrev Word := BitVec 32

def bit29Met (block : Vector Word 16) : Prop :=
  (secondPrefix block 3)[1].getLsbD 29 =
    (secondPrefix block 2)[1].getLsbD 29

def bit30Set (block : Vector Word 16) : Prop :=
  (secondPrefix block 3)[1].getLsbD 30 = true

instance (block : Vector Word 16) : Decidable (bit29Met block) := by
  unfold bit29Met
  infer_instance

instance (block : Vector Word 16) : Decidable (bit30Set block) := by
  unfold bit30Set
  infer_instance

/-- The source checks the current `c5` output before either signed m8 edit. -/
def correct29IfNeeded (block : Vector Word 16) : Vector Word 16 :=
  if bit29Met block then block else corrected block (20 : BitVec 5)

def correct30IfNeeded (block : Vector Word 16) : Vector Word 16 :=
  if bit30Set block then block else corrected block (21 : BitVec 5)

theorem correct29_meets_target (block : Vector Word 16) :
    bit29Met (correct29IfNeeded block) := by
  by_cases met : bit29Met block
  · simp only [correct29IfNeeded, met, ↓reduceIte]
  · have fixed := corrected_meets_c5_bit29 block
      (by simpa only [bit29Met] using met)
    simpa only [correct29IfNeeded, met, ↓reduceIte]
      using (show bit29Met (corrected block (20 : BitVec 5)) from fixed)

theorem correct30_sets_bit (block : Vector Word 16) :
    bit30Set (correct30IfNeeded block) := by
  by_cases set : bit30Set block
  · simp only [correct30IfNeeded, set, ↓reduceIte]
  · have zero : (secondPrefix block 3)[1].getLsbD 30 = false := by
      cases h : (secondPrefix block 3)[1].getLsbD 30 <;>
        simp_all [bit30Set]
    have fixed := corrected_meets_c5_bit30 block zero
    simpa only [correct30IfNeeded, set, ↓reduceIte]
      using (show bit30Set (corrected block (21 : BitVec 5)) from fixed)

theorem correct29_preserves_through_d5 (block : Vector Word 16) :
    secondPrefix (correct29IfNeeded block) 2 = secondPrefix block 2 := by
  by_cases met : bit29Met block
  · simp [correct29IfNeeded, met]
  · simpa [correct29IfNeeded, met] using
      corrected_preserves_through_d5 block (20 : BitVec 5)

theorem correct30_preserves_through_d5 (block : Vector Word 16) :
    secondPrefix (correct30IfNeeded block) 2 = secondPrefix block 2 := by
  by_cases set : bit30Set block
  · simp [correct30IfNeeded, set]
  · simpa [correct30IfNeeded, set] using
      corrected_preserves_through_d5 block (21 : BitVec 5)

theorem correct29_rejoins_first_round (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (correct29IfNeeded block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  by_cases met : bit29Met block
  · simp [correct29IfNeeded, met]
  · simpa [correct29IfNeeded, met] using
      corrected_rejoins_first_round block (20 : BitVec 5)

theorem correct30_rejoins_first_round (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (correct30IfNeeded block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  by_cases set : bit30Set block
  · simp [correct30IfNeeded, set]
  · simpa [correct30IfNeeded, set] using
      corrected_rejoins_first_round block (21 : BitVec 5)

private theorem bit20_of_same_low_twentyone (left right : Word)
    (same : left.setWidth 21 = right.setWidth 21) :
    left.getLsbD 20 = right.getLsbD 20 := by
  have bit := congrArg (fun word : BitVec 21 => word.getLsbD 20) same
  simpa using bit

private theorem bit20_add_high (value : Word) :
    (value + ((1 : Word) <<< 21)).getLsbD 20 =
      value.getLsbD 20 := by
  have low := BitVec.setWidth_add value ((1 : Word) <<< 21)
    (i := 21) (by decide)
  have zero : (((1 : Word) <<< 21).setWidth 21) = 0 := by decide +kernel
  simp only [zero, add_zero] at low
  exact bit20_of_same_low_twentyone _ _ low

private theorem bit20_sub_high (value : Word) :
    (value - ((1 : Word) <<< 21)).getLsbD 20 =
      value.getLsbD 20 := by
  have zero : (((1 : Word) <<< 21).setWidth 21) = 0 := by decide +kernel
  have negZero : (-((1 : Word) <<< 21)).setWidth 21 = 0 := by
    rw [BitVec.setWidth_neg_of_le (by decide), zero]
    simp
  simpa [sub_eq_add_neg] using
    (show (value + -((1 : Word) <<< 21)).getLsbD 20 =
      value.getLsbD 20 from by
        have low := BitVec.setWidth_add value (-((1 : Word) <<< 21))
          (i := 21) (by decide)
        simp only [negZero, add_zero] at low
        exact bit20_of_same_low_twentyone _ _ low)

private theorem rotate_nine_bit_twentynine (value : Word) :
    (value.rotateLeft 9).getLsbD 29 = value.getLsbD 20 := by
  simp

private theorem forward_c5_high_preserves_bit29
    (a b c d word : Word) (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< 21)
        else word - ((1 : Word) <<< 21)) 9).getLsbD 29 =
      (forwardSecond a b c d word 9).getLsbD 29 := by
  let delta : Word := (1 : Word) <<< 21
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd : a + majority b c d + (word + delta) + 0x5a827999 =
      preimage + delta := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub : a + majority b c d + (word - delta) + 0x5a827999 =
      preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  cases add
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 9).getLsbD 29 =
        ((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD 29
    rw [shiftedSub, rotate_nine_bit_twentynine,
      rotate_nine_bit_twentynine]
    exact bit20_sub_high preimage
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 9).getLsbD 29 =
        ((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD 29
    rw [shiftedAdd, rotate_nine_bit_twentynine,
      rotate_nine_bit_twentynine]
    exact bit20_add_high preimage

def lowerTargetPosition (index : Nat) : Prop :=
  index ∈ [25, 26, 28]

private theorem lower_delta_low_twenty (bit : BitVec 5)
    (valid : bit = 20 ∨ bit = 21) :
    (((1 : Word) <<< bit.toNat).setWidth 20) = 0 := by
  rcases valid with rfl | rfl <;> decide +kernel

private theorem lower_bit_of_same_low_twenty (left right : Word)
    (index : Nat) (valid : lowerTargetPosition index)
    (same : left.setWidth 20 = right.setWidth 20) :
    left.getLsbD (index - 9) = right.getLsbD (index - 9) := by
  have bit := congrArg
    (fun word : BitVec 20 => word.getLsbD (index - 9)) same
  simp only [lowerTargetPosition, List.mem_cons, List.not_mem_nil,
    or_false] at valid
  rcases valid with rfl | rfl | rfl
  all_goals simpa using bit

private theorem lower_bit_add_high (value delta : Word) (index : Nat)
    (valid : lowerTargetPosition index)
    (zero : delta.setWidth 20 = 0) :
    (value + delta).getLsbD (index - 9) =
      value.getLsbD (index - 9) := by
  have low := BitVec.setWidth_add value delta (i := 20) (by decide)
  simp only [zero, add_zero] at low
  exact lower_bit_of_same_low_twenty _ _ index valid low

private theorem lower_bit_sub_high (value delta : Word) (index : Nat)
    (valid : lowerTargetPosition index)
    (zero : delta.setWidth 20 = 0) :
    (value - delta).getLsbD (index - 9) =
      value.getLsbD (index - 9) := by
  have negZero : (-delta).setWidth 20 = 0 := by
    rw [BitVec.setWidth_neg_of_le (by decide), zero]
    simp
  simpa [sub_eq_add_neg] using
    lower_bit_add_high value (-delta) index valid negZero

private theorem rotate_nine_lower_bit (value : Word) (index : Nat)
    (valid : lowerTargetPosition index) :
    (value.rotateLeft 9).getLsbD index =
      value.getLsbD (index - 9) := by
  simp only [lowerTargetPosition, List.mem_cons, List.not_mem_nil,
    or_false] at valid
  rcases valid with rfl | rfl | rfl
  all_goals simp

private theorem forward_c5_signed_preserves_lower
    (a b c d word : Word) (bit : BitVec 5)
    (validBit : bit = 20 ∨ bit = 21)
    (index : Nat) (valid : lowerTargetPosition index) (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< bit.toNat)
        else word - ((1 : Word) <<< bit.toNat)) 9).getLsbD index =
      (forwardSecond a b c d word 9).getLsbD index := by
  let delta : Word := (1 : Word) <<< bit.toNat
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd : a + majority b c d + (word + delta) + 0x5a827999 =
      preimage + delta := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub : a + majority b c d + (word - delta) + 0x5a827999 =
      preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  have zero := lower_delta_low_twenty bit validBit
  cases add
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 9).getLsbD index =
        ((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD index
    rw [shiftedSub, rotate_nine_lower_bit _ index valid,
      rotate_nine_lower_bit _ index valid]
    exact lower_bit_sub_high preimage delta index valid zero
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 9).getLsbD index =
        ((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD index
    rw [shiftedAdd, rotate_nine_lower_bit _ index valid,
      rotate_nine_lower_bit _ index valid]
    exact lower_bit_add_high preimage delta index valid zero

theorem corrected_signed_preserves_lower (block : Vector Word 16)
    (bit : BitVec 5) (validBit : bit = 20 ∨ bit = 21)
    (index : Nat) (valid : lowerTargetPosition index) :
    (secondPrefix (corrected block bit) 3)[1].getLsbD index =
      (secondPrefix block 3)[1].getLsbD index := by
  rw [corrected_c5_output, original_c5_output]
  dsimp only [signedM8]
  split_ifs
  · exact forward_c5_signed_preserves_lower _ _ _ _ block[8]
      bit validBit index valid false
  · exact forward_c5_signed_preserves_lower _ _ _ _ block[8]
      bit validBit index valid true

/-- The bit-30 edit uses an m8 bit above the preimage of c5 bit 29. -/
theorem corrected30_preserves_c5_bit29 (block : Vector Word 16) :
    (secondPrefix (corrected block (21 : BitVec 5)) 3)[1].getLsbD 29 =
      (secondPrefix block 3)[1].getLsbD 29 := by
  rw [corrected_c5_output, original_c5_output]
  dsimp only [signedM8]
  split_ifs
  · exact forward_c5_high_preserves_bit29 _ _ _ _ block[8] false
  · exact forward_c5_high_preserves_bit29 _ _ _ _ block[8] true

theorem correct30_preserves_bit29_target (block : Vector Word 16)
    (met : bit29Met block) : bit29Met (correct30IfNeeded block) := by
  by_cases set : bit30Set block
  · simpa [correct30IfNeeded, set] using met
  · have fixed : bit29Met (corrected block (21 : BitVec 5)) := by
      unfold bit29Met at met ⊢
      rw [corrected30_preserves_c5_bit29,
        corrected_preserves_through_d5]
      exact met
    simpa only [correct30IfNeeded, set, ↓reduceIte] using fixed

theorem correct29_preserves_lower_bit (block : Vector Word 16)
    (index : Nat) (valid : lowerTargetPosition index) :
    (secondPrefix (correct29IfNeeded block) 3)[1].getLsbD index =
      (secondPrefix block 3)[1].getLsbD index := by
  by_cases met : bit29Met block
  · simp [correct29IfNeeded, met]
  · simpa [correct29IfNeeded, met] using
      corrected_signed_preserves_lower block (20 : BitVec 5)
        (Or.inl rfl) index valid

theorem correct30_preserves_lower_bit (block : Vector Word 16)
    (index : Nat) (valid : lowerTargetPosition index) :
    (secondPrefix (correct30IfNeeded block) 3)[1].getLsbD index =
      (secondPrefix block 3)[1].getLsbD index := by
  by_cases set : bit30Set block
  · simp [correct30IfNeeded, set]
  · simpa [correct30IfNeeded, set] using
      corrected_signed_preserves_lower block (21 : BitVec 5)
        (Or.inr rfl) index valid

def runSignedM8Tail (block : Vector Word 16) : Vector Word 16 :=
  correct30IfNeeded (correct29IfNeeded block)

theorem signed_tail_meets_both (block : Vector Word 16) :
    bit29Met (runSignedM8Tail block) ∧
      bit30Set (runSignedM8Tail block) := by
  constructor
  · exact correct30_preserves_bit29_target _ (correct29_meets_target block)
  · exact correct30_sets_bit _

theorem signed_tail_preserves_through_d5 (block : Vector Word 16) :
    secondPrefix (runSignedM8Tail block) 2 = secondPrefix block 2 := by
  rw [runSignedM8Tail, correct30_preserves_through_d5,
    correct29_preserves_through_d5]

theorem signed_tail_rejoins_first_round (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (runSignedM8Tail block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  rw [runSignedM8Tail, correct30_rejoins_first_round,
    correct29_rejoins_first_round]

theorem signed_tail_preserves_lower_bit (block : Vector Word 16)
    (index : Nat) (valid : lowerTargetPosition index) :
    (secondPrefix (runSignedM8Tail block) 3)[1].getLsbD index =
      (secondPrefix block 3)[1].getLsbD index := by
  rw [runSignedM8Tail, correct30_preserves_lower_bit _ index valid,
    correct29_preserves_lower_bit _ index valid]

def lowerTargetMet (block : Vector Word 16) (index : Nat) : Prop :=
  (secondPrefix block 3)[1].getLsbD index =
    (secondPrefix block 2)[1].getLsbD index

theorem signed_tail_preserves_lower_target (block : Vector Word 16)
    (index : Nat) (valid : lowerTargetPosition index)
    (met : lowerTargetMet block index) :
    lowerTargetMet (runSignedM8Tail block) index := by
  unfold lowerTargetMet at met ⊢
  rw [signed_tail_preserves_lower_bit block index valid,
    signed_tail_preserves_through_d5]
  exact met

private theorem shifted_state_contains_b (state : Cryptopals.MD4.State)
    (output : Word) :
    (Cryptopals.MD4StateShift55.shiftState state output)[2] = state[1] := by
  rfl

private theorem shifted_state_contains_c (state : Cryptopals.MD4.State)
    (output : Word) :
    (Cryptopals.MD4StateShift55.shiftState state output)[3] = state[2] := by
  rfl

private theorem d5_state_contains_a5 (block : Vector Word 16) :
    (secondPrefix block 2)[2] = (secondPrefix block 1)[1] := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix block 1) 1 1 block)[2] = (secondPrefix block 1)[1]
  rw [Cryptopals.MD4StateShift55.round_step_is_shift]
  exact shifted_state_contains_b _ _

private theorem d5_state_contains_b4 (block : Vector Word 16) :
    (secondPrefix block 2)[3] = (secondPrefix block 1)[2] := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix block 1) 1 1 block)[3] = (secondPrefix block 1)[2]
  rw [Cryptopals.MD4StateShift55.round_step_is_shift]
  exact shifted_state_contains_c _ _

theorem signed_tail_preserves_d5_bit18_target (block : Vector Word 16)
    (met : Cryptopals.MD4D5HighLoop55.bit18TargetMet block) :
    Cryptopals.MD4D5HighLoop55.bit18TargetMet
      (runSignedM8Tail block) := by
  unfold Cryptopals.MD4D5HighLoop55.bit18TargetMet at met ⊢
  rw [← d5_state_contains_a5 block] at met
  rw [← d5_state_contains_a5 (runSignedM8Tail block),
    signed_tail_preserves_through_d5]
  exact met

theorem signed_tail_preserves_d5_high_target (block : Vector Word 16)
    (index : Nat)
    (met : Cryptopals.MD4D5HighLoop55.highTargetMet block index) :
    Cryptopals.MD4D5HighLoop55.highTargetMet
      (runSignedM8Tail block) index := by
  unfold Cryptopals.MD4D5HighLoop55.highTargetMet at met ⊢
  rw [← d5_state_contains_b4 block] at met
  rw [← d5_state_contains_b4 (runSignedM8Tail block),
    signed_tail_preserves_through_d5]
  exact met

/-- The two source-order signed m8 branches can follow the complete d5
    stage without disturbing any of its five proven targets. -/
theorem signed_tail_after_complete_d5 (block : Vector Word 16)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block) :
    let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 block
    let afterC5 := runSignedM8Tail afterD5
    bit29Met afterC5 ∧ bit30Set afterC5 ∧
      Cryptopals.MD4D5HighLoop55.bit18TargetMet afterC5 ∧
      (∀ index, Cryptopals.MD4D5HighLoop55.highPosition index →
        Cryptopals.MD4D5HighLoop55.highTargetMet afterC5 index) := by
  let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 block
  let afterC5 := runSignedM8Tail afterD5
  have targets : Cryptopals.MD4D5HighLoop55.bit18TargetMet afterD5 ∧
      (∀ index, Cryptopals.MD4D5HighLoop55.highPosition index →
        Cryptopals.MD4D5HighLoop55.highTargetMet afterD5 index) :=
    Cryptopals.MD4D5HighLoop55.complete_d5_loop_meets_targets block guards
  have tail := signed_tail_meets_both afterD5
  exact ⟨tail.1, tail.2,
    signed_tail_preserves_d5_bit18_target afterD5 targets.1,
    fun index valid =>
      signed_tail_preserves_d5_high_target afterD5 index
        (targets.2 index valid)⟩

end Cryptopals.MD4C5M8Loop55
