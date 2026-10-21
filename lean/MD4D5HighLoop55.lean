import MD4A5Selector55
import MD4SecondRound55

set_option autoImplicit false

namespace Cryptopals.MD4D5HighLoop55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4GeneralRepair55
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4D5M1Correction55
open Cryptopals.MD4A5Selector55
open Cryptopals.MD4B5BitCorrection55

abbrev Word := BitVec 32

/-- The four high-bit iterations following Naito's special bit-18 step. -/
def highPosition (index : Nat) : Prop := index ∈ [25, 26, 28, 31]

def signedM4 (block : Vector Word 16) (index : Nat) : Word :=
  let a2 := (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
  let delta := (1 : Word) <<< (index - 5)
  if a2.getLsbD (index - 2) then block[4] - delta else block[4] + delta

/-- This is the production m4 edit followed by inverse solutions for m5–m8. -/
def repairHighStep (block : Vector Word 16) (index : Nat) :
    Vector Word 16 :=
  modifyAndRepair Cryptopals.MD4.initial block ⟨4, by decide⟩
    (signedM4 block index)

private theorem high_delta_low_fourteen (index : Nat)
    (valid : highPosition index) :
    ((1 : Word) <<< (index - 5)).setWidth 14 = 0 := by
  simp only [highPosition, List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl
  all_goals decide +kernel

private theorem bit13_of_same_low_fourteen (left right : Word)
    (same : left.setWidth 14 = right.setWidth 14) :
    left.getLsbD 13 = right.getLsbD 13 := by
  have bit := congrArg (fun word : BitVec 14 => word.getLsbD 13) same
  simpa using bit

private theorem bit13_add_high (value delta : Word)
    (zero : delta.setWidth 14 = 0) :
    (value + delta).getLsbD 13 = value.getLsbD 13 := by
  have low := BitVec.setWidth_add value delta (i := 14) (by decide)
  simp only [zero, add_zero] at low
  exact bit13_of_same_low_fourteen _ _ low

private theorem bit13_sub_high (value delta : Word)
    (zero : delta.setWidth 14 = 0) :
    (value - delta).getLsbD 13 = value.getLsbD 13 := by
  have negZero : (-delta).setWidth 14 = 0 := by
    rw [BitVec.setWidth_neg_of_le (by decide), zero]
    simp
  simpa [sub_eq_add_neg] using bit13_add_high value (-delta) negZero

private theorem rotate_five_bit_eighteen (value : Word) :
    (value.rotateLeft 5).getLsbD 18 = value.getLsbD 13 := by
  simp

private theorem forward_second_add_high (a b c d word delta : Word)
    (zero : delta.setWidth 14 = 0) :
    (forwardSecond a b c d (word + delta) 5).getLsbD 18 =
      (forwardSecond a b c d word 5).getLsbD 18 := by
  simp only [forwardSecond, forwardWord, rotate_five_bit_eighteen]
  have rearrange : a + majority b c d + (word + delta) + 0x5a827999 =
      (a + majority b c d + word + 0x5a827999) + delta := by
    simp [add_assoc, add_comm, add_left_comm]
  rw [rearrange]
  exact bit13_add_high _ delta zero

private theorem forward_second_sub_high (a b c d word delta : Word)
    (zero : delta.setWidth 14 = 0) :
    (forwardSecond a b c d (word - delta) 5).getLsbD 18 =
      (forwardSecond a b c d word 5).getLsbD 18 := by
  simpa only [sub_eq_add_neg] using
    forward_second_add_high a b c d word (-delta) (by
      rw [BitVec.setWidth_neg_of_le (by decide), zero]
      simp)

theorem repair_high_preserves_first_round (block : Vector Word 16)
    (index : Nat) :
    firstRoundPrefix Cryptopals.MD4.initial (repairHighStep block index) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  exact modify_and_repair_preserves_later_first_round
    Cryptopals.MD4.initial block ⟨4, by decide⟩ (signedM4 block index)
    16 (by decide)

theorem repair_high_preserves_early_prefix (block : Vector Word 16)
    (index count : Nat) (early : count ≤ 4) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairHighStep block index) count =
        firstRoundPrefix Cryptopals.MD4.initial block count := by
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨4, by decide⟩ (signedM4 block index)
  have repairs : ∀ n ≤ 4,
      firstRoundPrefix Cryptopals.MD4.initial
        (repairFollowing Cryptopals.MD4.initial changed
          ⟨4, by decide⟩
          (fun step => (firstRoundPrefix Cryptopals.MD4.initial block
            (step.val + 1))[1]) n) count =
        firstRoundPrefix Cryptopals.MD4.initial changed count := by
    intro n bound
    induction n with
    | zero => rfl
    | succ n ih =>
        rw [repair_succ Cryptopals.MD4.initial changed
          ⟨4, by decide⟩ _ n (by omega)]
        rw [force_first_round_step_preserves_prefix _ _ _ _ count
          (by simpa using (show count ≤ 4 + 1 + n by omega))]
        exact ih (by omega)
  change firstRoundPrefix Cryptopals.MD4.initial
    (repairFollowing Cryptopals.MD4.initial changed
      ⟨4, by decide⟩
      (fun step => (firstRoundPrefix Cryptopals.MD4.initial block
        (step.val + 1))[1]) 4) count = _
  rw [repairs 4 (by decide)]
  exact prefix_rewrite_preserves_before Cryptopals.MD4.initial block
    ⟨4, by decide⟩ (signedM4 block index) count early

/-- The selected sign makes the m4 edit toggle exactly one a2 bit.  No carry
    or borrow reaches any other a2 position. -/
theorem repair_high_toggles_a2 (block : Vector Word 16)
    (index : Nat) (valid : highPosition index) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairHighStep block index) 5)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[1] ^^^
      ((1 : Word) <<< (index - 2)) := by
  have before := repair_high_preserves_early_prefix block index 4 (by decide)
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (repairHighStep block index) 4)
    0 4 (repairHighStep block index))[1] =
    (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 4) 0 4 block)[1] ^^^
      ((1 : Word) <<< (index - 2))
  rw [before, first_round_step_output, first_round_step_output]
  have a2Output :
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[1] =
      forwardFirst
        (firstRoundPrefix Cryptopals.MD4.initial block 4)[0]
        (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]
        (firstRoundPrefix Cryptopals.MD4.initial block 4)[2]
        (firstRoundPrefix Cryptopals.MD4.initial block 4)[3]
        block[4] 3 := by
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 4) 0 4 block)[1] = _
    rw [first_round_step_output]
    simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  have changed : inputWord (repairHighStep block index) 0 4 =
      signedM4 block index := by
    simpa [inputWord, Cryptopals.MD4.wordIndex, repairHighStep] using
      (modify_and_repair_keeps_changed_word
        Cryptopals.MD4.initial block ⟨4, by decide⟩ (signedM4 block index))
  rw [changed]
  simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  simp only [signedM4, a2Output]
  simp only [highPosition, List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl
  · simpa [BitVec.toNat_add] using
      (Cryptopals.MD4C5M8Correction55.signed_first_three_toggles_one_bit
        (firstRoundPrefix Cryptopals.MD4.initial block 4) block[4] (20#5))
  · simpa [BitVec.toNat_add] using
      (Cryptopals.MD4C5M8Correction55.signed_first_three_toggles_one_bit
        (firstRoundPrefix Cryptopals.MD4.initial block 4) block[4] (21#5))
  · simpa [BitVec.toNat_add] using
      (Cryptopals.MD4C5M8Correction55.signed_first_three_toggles_one_bit
        (firstRoundPrefix Cryptopals.MD4.initial block 4) block[4] (23#5))
  · simpa [BitVec.toNat_add] using
      (Cryptopals.MD4C5M8Correction55.signed_first_three_toggles_one_bit
        (firstRoundPrefix Cryptopals.MD4.initial block 4) block[4] (26#5))

theorem repair_high_preserves_other_first_round_output
    (block : Vector Word 16) (index : Nat) (step : Fin 16)
    (other : step.val ≠ 4) :
    (firstRoundPrefix Cryptopals.MD4.initial (repairHighStep block index)
      (step.val + 1))[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block (step.val + 1))[1] := by
  by_cases early : step.val < 4
  · rw [repair_high_preserves_early_prefix block index (step.val + 1)
      (by omega)]
  by_cases middle : step.val < 9
  · exact modify_and_repair_restores_next_four
      Cryptopals.MD4.initial block ⟨4, by decide⟩ (signedM4 block index)
      step (by change 4 + 1 ≤ step.val ∧ step.val ≤ 4 + 4; omega)
  · exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (modify_and_repair_preserves_later_first_round
        Cryptopals.MD4.initial block ⟨4, by decide⟩ (signedM4 block index)
        (step.val + 1) (by change 4 + 5 ≤ step.val + 1 ∧ step.val + 1 ≤ 16; omega))

theorem repair_high_preserves_guards (block : Vector Word 16)
    (index : Nat) (guards : selectorGuards block) :
    selectorGuards (repairHighStep block index) := by
  rcases guards with ⟨ha1, hc1, hb1⟩
  unfold selectorGuards
  rw [repair_high_preserves_early_prefix block index 1 (by decide),
    repair_high_preserves_early_prefix block index 3 (by decide),
    repair_high_preserves_early_prefix block index 4 (by decide)]
  exact ⟨ha1, hc1, hb1⟩

theorem repair_high_preserves_d1_zero (block : Vector Word 16)
    (index : Nat)
    (zero : (firstRoundPrefix Cryptopals.MD4.initial block 2)[1] &&& mask = 0) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairHighStep block index) 2)[1] &&& mask = 0 := by
  rw [repair_high_preserves_early_prefix block index 2 (by decide)]
  exact zero

theorem repair_high_preserves_a5 (block : Vector Word 16)
    (index : Nat) :
    secondPrefix (repairHighStep block index) 1 = secondPrefix block 1 := by
  apply second_prefix_eq_of_same_first_and_words
  · exact repair_high_preserves_first_round block index
  · intro step before
    have stepZero : step = 0 := by omega
    subst step
    simpa [inputWord, Cryptopals.MD4.wordIndex, repairHighStep] using
      (modify_and_repair_keeps_earlier_word
      Cryptopals.MD4.initial block ⟨4, by decide⟩ (signedM4 block index)
      ⟨0, by decide⟩ (by decide))

theorem repair_high_preserves_d5_bit18 (block : Vector Word 16)
    (index : Nat) (valid : highPosition index) :
    (secondPrefix (repairHighStep block index) 2)[1].getLsbD 18 =
      (secondPrefix block 2)[1].getLsbD 18 := by
  have before := repair_high_preserves_a5 block index
  change (Cryptopals.MD4.roundStep
    (secondPrefix (repairHighStep block index) 1) 1 1
      (repairHighStep block index))[1].getLsbD 18 =
    (Cryptopals.MD4.roundStep (secondPrefix block 1) 1 1 block)[1].getLsbD 18
  rw [before, second_round_step_output, second_round_step_output]
  have changed : inputWord (repairHighStep block index) 1 1 =
      signedM4 block index := by
    simpa [inputWord, Cryptopals.MD4.wordIndex, repairHighStep] using
      (modify_and_repair_keeps_changed_word
        Cryptopals.MD4.initial block ⟨4, by decide⟩ (signedM4 block index))
  rw [changed]
  simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  dsimp only [signedM4]
  split_ifs
  · exact forward_second_sub_high _ _ _ _ block[4] _
      (high_delta_low_fourteen index valid)
  · exact forward_second_add_high _ _ _ _ block[4] _
      (high_delta_low_fourteen index valid)

private theorem rotate_five_high_bit (value : Word) (index : Nat)
    (valid : highPosition index) :
    (value.rotateLeft 5).getLsbD index =
      value.getLsbD (index - 5) := by
  simp only [highPosition, List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl
  all_goals simp

private theorem high_delta_isolated (index : Nat)
    (valid : highPosition index) :
    let delta : Word := (1 : Word) <<< (index - 5)
    (index - 5) < 32 ∧
      delta.toNat % 2 ^ (index - 5) = 0 ∧
      delta.getLsbD (index - 5) = true := by
  simp only [highPosition, List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl
  all_goals decide +kernel

private theorem high_delta_below_prior (index prior : Nat)
    (valid : highPosition index) (priorValid : highPosition prior)
    (earlier : prior < index) :
    ((1 : Word) <<< (index - 5)).setWidth (prior - 4) = 0 := by
  simp only [highPosition, List.mem_cons, List.not_mem_nil, or_false] at valid priorValid
  rcases valid with rfl | rfl | rfl | rfl
  all_goals rcases priorValid with rfl | rfl | rfl | rfl
  all_goals first | omega | decide +kernel

private theorem bit_below_of_same_low (left right : Word) (prior : Nat)
    (priorValid : highPosition prior)
    (same : left.setWidth (prior - 4) = right.setWidth (prior - 4)) :
    left.getLsbD (prior - 5) = right.getLsbD (prior - 5) := by
  have bit := congrArg
    (fun word : BitVec (prior - 4) => word.getLsbD (prior - 5)) same
  simp only [highPosition, List.mem_cons, List.not_mem_nil, or_false] at priorValid
  rcases priorValid with rfl | rfl | rfl | rfl
  all_goals simpa using bit

private theorem prior_bit_add_high (value delta : Word) (prior : Nat)
    (priorValid : highPosition prior)
    (zero : delta.setWidth (prior - 4) = 0) :
    (value + delta).getLsbD (prior - 5) =
      value.getLsbD (prior - 5) := by
  have within : prior - 4 ≤ 32 := by
    simp only [highPosition, List.mem_cons, List.not_mem_nil, or_false] at priorValid
    rcases priorValid with rfl | rfl | rfl | rfl <;> omega
  have low := BitVec.setWidth_add value delta (i := prior - 4) within
  simp only [zero, add_zero] at low
  exact bit_below_of_same_low _ _ prior priorValid low

private theorem prior_bit_sub_high (value delta : Word) (prior : Nat)
    (priorValid : highPosition prior)
    (zero : delta.setWidth (prior - 4) = 0) :
    (value - delta).getLsbD (prior - 5) =
      value.getLsbD (prior - 5) := by
  have within : prior - 4 ≤ 32 := by
    simp only [highPosition, List.mem_cons, List.not_mem_nil, or_false] at priorValid
    rcases priorValid with rfl | rfl | rfl | rfl <;> omega
  have negZero : (-delta).setWidth (prior - 4) = 0 := by
    rw [BitVec.setWidth_neg_of_le within, zero]
    simp
  simpa [sub_eq_add_neg] using
    prior_bit_add_high value (-delta) prior priorValid negZero

private theorem forward_second_high_bit_flips (a b c d word : Word)
    (index : Nat) (valid : highPosition index) (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< (index - 5))
        else word - ((1 : Word) <<< (index - 5))) 5).getLsbD index =
      !(forwardSecond a b c d word 5).getLsbD index := by
  let delta : Word := (1 : Word) <<< (index - 5)
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd : a + majority b c d + (word + delta) + 0x5a827999 =
      preimage + delta := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub : a + majority b c d + (word - delta) + 0x5a827999 =
      preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  obtain ⟨within, lowZero, set⟩ := high_delta_isolated index valid
  cases add
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 5).getLsbD index =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 5).getLsbD index
    rw [shiftedSub, rotate_five_high_bit _ index valid,
      rotate_five_high_bit _ index valid]
    exact sub_isolated_bit_flips preimage delta (index - 5)
      within lowZero set
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 5).getLsbD index =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 5).getLsbD index
    rw [shiftedAdd, rotate_five_high_bit _ index valid,
      rotate_five_high_bit _ index valid]
    exact add_isolated_bit_flips preimage delta (index - 5)
      within lowZero set

private theorem forward_second_preserves_prior (a b c d word : Word)
    (index prior : Nat) (valid : highPosition index)
    (priorValid : highPosition prior) (earlier : prior < index)
    (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< (index - 5))
        else word - ((1 : Word) <<< (index - 5))) 5).getLsbD prior =
      (forwardSecond a b c d word 5).getLsbD prior := by
  let delta : Word := (1 : Word) <<< (index - 5)
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd : a + majority b c d + (word + delta) + 0x5a827999 =
      preimage + delta := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub : a + majority b c d + (word - delta) + 0x5a827999 =
      preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  have zero := high_delta_below_prior index prior valid priorValid earlier
  cases add
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 5).getLsbD prior =
        ((a + majority b c d + word + 0x5a827999).rotateLeft 5).getLsbD prior
    rw [shiftedSub, rotate_five_high_bit _ prior priorValid,
      rotate_five_high_bit _ prior priorValid]
    exact prior_bit_sub_high preimage delta prior priorValid zero
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 5).getLsbD prior =
        ((a + majority b c d + word + 0x5a827999).rotateLeft 5).getLsbD prior
    rw [shiftedAdd, rotate_five_high_bit _ prior priorValid,
      rotate_five_high_bit _ prior priorValid]
    exact prior_bit_add_high preimage delta prior priorValid zero

theorem repair_high_flips_target_bit (block : Vector Word 16)
    (index : Nat) (valid : highPosition index) :
    (secondPrefix (repairHighStep block index) 2)[1].getLsbD index =
      !(secondPrefix block 2)[1].getLsbD index := by
  have before := repair_high_preserves_a5 block index
  change (Cryptopals.MD4.roundStep
    (secondPrefix (repairHighStep block index) 1) 1 1
      (repairHighStep block index))[1].getLsbD index =
    !(Cryptopals.MD4.roundStep
      (secondPrefix block 1) 1 1 block)[1].getLsbD index
  rw [before, second_round_step_output, second_round_step_output]
  have changed : inputWord (repairHighStep block index) 1 1 =
      signedM4 block index := by
    simpa [inputWord, Cryptopals.MD4.wordIndex, repairHighStep] using
      (modify_and_repair_keeps_changed_word
        Cryptopals.MD4.initial block ⟨4, by decide⟩ (signedM4 block index))
  rw [changed]
  simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  dsimp only [signedM4]
  split_ifs
  · exact forward_second_high_bit_flips _ _ _ _ block[4] index valid false
  · exact forward_second_high_bit_flips _ _ _ _ block[4] index valid true

theorem repair_high_preserves_prior_bit (block : Vector Word 16)
    (index prior : Nat) (valid : highPosition index)
    (priorValid : highPosition prior) (earlier : prior < index) :
    (secondPrefix (repairHighStep block index) 2)[1].getLsbD prior =
      (secondPrefix block 2)[1].getLsbD prior := by
  have before := repair_high_preserves_a5 block index
  change (Cryptopals.MD4.roundStep
    (secondPrefix (repairHighStep block index) 1) 1 1
      (repairHighStep block index))[1].getLsbD prior =
    (Cryptopals.MD4.roundStep
      (secondPrefix block 1) 1 1 block)[1].getLsbD prior
  rw [before, second_round_step_output, second_round_step_output]
  have changed : inputWord (repairHighStep block index) 1 1 =
      signedM4 block index := by
    simpa [inputWord, Cryptopals.MD4.wordIndex, repairHighStep] using
      (modify_and_repair_keeps_changed_word
        Cryptopals.MD4.initial block ⟨4, by decide⟩ (signedM4 block index))
  rw [changed]
  simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  dsimp only [signedM4]
  split_ifs
  · exact forward_second_preserves_prior _ _ _ _ block[4]
      index prior valid priorValid earlier false
  · exact forward_second_preserves_prior _ _ _ _ block[4]
      index prior valid priorValid earlier true

theorem repair_high_preserves_prepared (block : Vector Word 16)
    (index : Nat) (prepared : preparedForD5 block) :
    preparedForD5 (repairHighStep block index) :=
  ⟨repair_high_preserves_guards block index prepared.1,
    repair_high_preserves_d1_zero block index prepared.2⟩

def highTargetMet (block : Vector Word 16) (index : Nat) : Prop :=
  (secondPrefix block 2)[1].getLsbD index =
    (secondPrefix block 1)[2].getLsbD index

instance (block : Vector Word 16) (index : Nat) :
    Decidable (highTargetMet block index) := by
  unfold highTargetMet
  infer_instance

/-- The production loop skips a correct bit and repairs a mismatched bit. -/
def repairHighIfNeeded (block : Vector Word 16) (index : Nat) :
    Vector Word 16 :=
  if highTargetMet block index then block else repairHighStep block index

theorem high_if_needed_meets_target (block : Vector Word 16)
    (index : Nat) (valid : highPosition index) :
    highTargetMet (repairHighIfNeeded block index) index := by
  by_cases met : highTargetMet block index
  · simp [repairHighIfNeeded, met]
  · simp only [repairHighIfNeeded, met, ↓reduceIte]
    unfold highTargetMet
    rw [repair_high_flips_target_bit block index valid,
      repair_high_preserves_a5 block index]
    unfold highTargetMet at met
    cases hd : (secondPrefix block 2)[1].getLsbD index <;>
      cases hr : (secondPrefix block 1)[2].getLsbD index <;> simp_all

theorem high_if_needed_preserves_prepared (block : Vector Word 16)
    (index : Nat) (prepared : preparedForD5 block) :
    preparedForD5 (repairHighIfNeeded block index) := by
  by_cases met : highTargetMet block index
  · simpa [repairHighIfNeeded, met] using prepared
  · simpa [repairHighIfNeeded, met] using
      repair_high_preserves_prepared block index prepared

theorem high_if_needed_preserves_first_round (block : Vector Word 16)
    (index : Nat) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairHighIfNeeded block index) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  by_cases met : highTargetMet block index
  · simp [repairHighIfNeeded, met]
  · simpa [repairHighIfNeeded, met] using
      repair_high_preserves_first_round block index

theorem high_if_needed_preserves_a5 (block : Vector Word 16)
    (index : Nat) :
    secondPrefix (repairHighIfNeeded block index) 1 =
      secondPrefix block 1 := by
  by_cases met : highTargetMet block index
  · simp [repairHighIfNeeded, met]
  · simpa [repairHighIfNeeded, met] using
      repair_high_preserves_a5 block index

theorem high_if_needed_preserves_d5_bit18 (block : Vector Word 16)
    (index : Nat) (valid : highPosition index) :
    (secondPrefix (repairHighIfNeeded block index) 2)[1].getLsbD 18 =
      (secondPrefix block 2)[1].getLsbD 18 := by
  by_cases met : highTargetMet block index
  · simp [repairHighIfNeeded, met]
  · simpa [repairHighIfNeeded, met] using
      repair_high_preserves_d5_bit18 block index valid

theorem high_if_needed_preserves_prior_bit (block : Vector Word 16)
    (index prior : Nat) (valid : highPosition index)
    (priorValid : highPosition prior) (earlier : prior < index) :
    (secondPrefix (repairHighIfNeeded block index) 2)[1].getLsbD prior =
      (secondPrefix block 2)[1].getLsbD prior := by
  by_cases met : highTargetMet block index
  · simp [repairHighIfNeeded, met]
  · simpa [repairHighIfNeeded, met] using
      repair_high_preserves_prior_bit block index prior valid priorValid earlier

theorem high_if_needed_preserves_prior_target (block : Vector Word 16)
    (index prior : Nat) (valid : highPosition index)
    (priorValid : highPosition prior) (earlier : prior < index)
    (met : highTargetMet block prior) :
    highTargetMet (repairHighIfNeeded block index) prior := by
  unfold highTargetMet at met ⊢
  rw [high_if_needed_preserves_prior_bit block index prior valid priorValid earlier,
    high_if_needed_preserves_a5]
  exact met

def runHighD5 (block : Vector Word 16) : Vector Word 16 :=
  [25, 26, 28, 31].foldl repairHighIfNeeded block

theorem high_loop_preserves_prepared (block : Vector Word 16)
    (prepared : preparedForD5 block) :
    preparedForD5 (runHighD5 block) := by
  simp only [runHighD5, List.foldl_cons, List.foldl_nil]
  exact high_if_needed_preserves_prepared _ 31
    (high_if_needed_preserves_prepared _ 28
      (high_if_needed_preserves_prepared _ 26
        (high_if_needed_preserves_prepared block 25 prepared)))

theorem high_loop_preserves_first_round (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (runHighD5 block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  simp only [runHighD5, List.foldl_cons, List.foldl_nil]
  rw [high_if_needed_preserves_first_round,
    high_if_needed_preserves_first_round,
    high_if_needed_preserves_first_round,
    high_if_needed_preserves_first_round]

theorem high_loop_preserves_a5 (block : Vector Word 16) :
    secondPrefix (runHighD5 block) 1 = secondPrefix block 1 := by
  simp only [runHighD5, List.foldl_cons, List.foldl_nil]
  rw [high_if_needed_preserves_a5, high_if_needed_preserves_a5,
    high_if_needed_preserves_a5, high_if_needed_preserves_a5]

theorem high_loop_preserves_d5_bit18 (block : Vector Word 16) :
    (secondPrefix (runHighD5 block) 2)[1].getLsbD 18 =
      (secondPrefix block 2)[1].getLsbD 18 := by
  simp only [runHighD5, List.foldl_cons, List.foldl_nil]
  rw [high_if_needed_preserves_d5_bit18 _ 31 (by unfold highPosition; decide),
    high_if_needed_preserves_d5_bit18 _ 28 (by unfold highPosition; decide),
    high_if_needed_preserves_d5_bit18 _ 26 (by unfold highPosition; decide),
    high_if_needed_preserves_d5_bit18 _ 25 (by unfold highPosition; decide)]

theorem high_loop_keeps_bit18_target (block : Vector Word 16)
    (met : (secondPrefix block 2)[1].getLsbD 18 =
      (secondPrefix block 1)[1].getLsbD 18) :
    (secondPrefix (runHighD5 block) 2)[1].getLsbD 18 =
      (secondPrefix (runHighD5 block) 1)[1].getLsbD 18 := by
  rw [high_loop_preserves_d5_bit18, high_loop_preserves_a5]
  exact met

/-- Every high d5 condition remains true after all four source-order tests,
    including tests skipped because their target bit was already correct. -/
theorem high_loop_meets_high_targets (block : Vector Word 16)
    (index : Nat) (valid : highPosition index) :
    highTargetMet (runHighD5 block) index := by
  simp only [highPosition, List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl
  · simp only [runHighD5, List.foldl_cons, List.foldl_nil]
    apply high_if_needed_preserves_prior_target _ 31 25
      (by unfold highPosition; decide) (by unfold highPosition; decide) (by decide)
    apply high_if_needed_preserves_prior_target _ 28 25
      (by unfold highPosition; decide) (by unfold highPosition; decide) (by decide)
    apply high_if_needed_preserves_prior_target _ 26 25
      (by unfold highPosition; decide) (by unfold highPosition; decide) (by decide)
    exact high_if_needed_meets_target block 25 (by unfold highPosition; decide)
  · simp only [runHighD5, List.foldl_cons, List.foldl_nil]
    apply high_if_needed_preserves_prior_target _ 31 26
      (by unfold highPosition; decide) (by unfold highPosition; decide) (by decide)
    apply high_if_needed_preserves_prior_target _ 28 26
      (by unfold highPosition; decide) (by unfold highPosition; decide) (by decide)
    exact high_if_needed_meets_target _ 26 (by unfold highPosition; decide)
  · simp only [runHighD5, List.foldl_cons, List.foldl_nil]
    apply high_if_needed_preserves_prior_target _ 31 28
      (by unfold highPosition; decide) (by unfold highPosition; decide) (by decide)
    exact high_if_needed_meets_target _ 28 (by unfold highPosition; decide)
  · simp only [runHighD5, List.foldl_cons, List.foldl_nil]
    exact high_if_needed_meets_target _ 31 (by unfold highPosition; decide)

/-- The actual a5 preparation, special signed d5 bit-18 correction, and
    subsequent four high-bit repairs compose without losing any d5 target. -/
theorem prepared_d5_loop_meets_all_targets (block : Vector Word 16)
    (edits : List (Nat × Bool))
    (valid : ∀ edit ∈ edits, allowedA5Bit edit.1)
    (bad :
      let prepared := applyA5Edits
        (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) edits
      (secondPrefix prepared 2)[1].getLsbD 18 ≠
        (secondPrefix prepared 1)[1].getLsbD 18) :
    let prepared := applyA5Edits
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) edits
    let final := runHighD5 (correction prepared)
    (secondPrefix final 2)[1].getLsbD 18 =
      (secondPrefix final 1)[1].getLsbD 18 ∧
    ∀ index, highPosition index → highTargetMet final index := by
  constructor
  · apply high_loop_keeps_bit18_target
    exact d5_correction_meets_target_after_a5_edits block edits valid bad
  · intro index high
    exact high_loop_meets_high_targets _ index high

def bit18TargetMet (block : Vector Word 16) : Prop :=
  (secondPrefix block 2)[1].getLsbD 18 =
    (secondPrefix block 1)[1].getLsbD 18

instance (block : Vector Word 16) : Decidable (bit18TargetMet block) := by
  unfold bit18TargetMet
  infer_instance

def correctBit18IfNeeded (block : Vector Word 16) :
    Vector Word 16 :=
  if bit18TargetMet block then block else correction block

theorem bit18_if_needed_meets_target (block : Vector Word 16)
    (guards : selectorGuards block) :
    bit18TargetMet (correctBit18IfNeeded block) := by
  by_cases met : bit18TargetMet block
  · simp only [correctBit18IfNeeded, met, ↓reduceIte]
  · have corrected := correction_meets_d5_bit18_of_guards block guards
      (by simpa only [bit18TargetMet] using met)
    simpa only [correctBit18IfNeeded, met, ↓reduceIte]
      using (show bit18TargetMet (correction block) from corrected)

theorem bit18_if_needed_preserves_first_round (block : Vector Word 16)
    (guards : selectorGuards block) :
    firstRoundPrefix Cryptopals.MD4.initial
      (correctBit18IfNeeded block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  by_cases met : bit18TargetMet block
  · simp [correctBit18IfNeeded, met]
  · simpa [correctBit18IfNeeded, met] using
      correction_rejoins_first_round_of_guards block guards

theorem bit18_if_needed_preserves_a5 (block : Vector Word 16)
    (guards : selectorGuards block) :
    secondPrefix (correctBit18IfNeeded block) 1 =
      secondPrefix block 1 := by
  by_cases met : bit18TargetMet block
  · simp [correctBit18IfNeeded, met]
  · simpa [correctBit18IfNeeded, met] using
      correction_preserves_a5 block
        (correction_rejoins_first_round_of_guards block guards)

def runCompleteD5 (block : Vector Word 16) : Vector Word 16 :=
  runHighD5 (correctBit18IfNeeded block)

theorem complete_d5_loop_preserves_first_round (block : Vector Word 16)
    (guards : selectorGuards block) :
    firstRoundPrefix Cryptopals.MD4.initial (runCompleteD5 block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  rw [runCompleteD5, high_loop_preserves_first_round,
    bit18_if_needed_preserves_first_round block guards]

theorem complete_d5_loop_preserves_a5 (block : Vector Word 16)
    (guards : selectorGuards block) :
    secondPrefix (runCompleteD5 block) 1 = secondPrefix block 1 := by
  rw [runCompleteD5, high_loop_preserves_a5,
    bit18_if_needed_preserves_a5 block guards]

theorem complete_d5_loop_meets_targets (block : Vector Word 16)
    (guards : selectorGuards block) :
    bit18TargetMet (runCompleteD5 block) ∧
    ∀ index, highPosition index → highTargetMet (runCompleteD5 block) index := by
  constructor
  · unfold runCompleteD5 bit18TargetMet
    apply high_loop_keeps_bit18_target
    exact bit18_if_needed_meets_target block guards
  · intro index valid
    exact high_loop_meets_high_targets _ index valid

/-- Unconditional source-order d5 stage, including a skipped or corrected
    bit 18 and any subset of the seven preceding a5 repairs. -/
theorem prepared_complete_d5_loop_meets_targets (block : Vector Word 16)
    (edits : List (Nat × Bool))
    (valid : ∀ edit ∈ edits, allowedA5Bit edit.1) :
    let prepared := applyA5Edits
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) edits
    let final := runCompleteD5 prepared
    bit18TargetMet final ∧
      (∀ index, highPosition index → highTargetMet final index) ∧
      firstRoundPrefix Cryptopals.MD4.initial final 16 =
        firstRoundPrefix Cryptopals.MD4.initial prepared 16 := by
  have guards := (prepared_prefix_survives_a5_edits block edits valid).1
  exact ⟨(complete_d5_loop_meets_targets _ guards).1,
    (complete_d5_loop_meets_targets _ guards).2,
    complete_d5_loop_preserves_first_round _ guards⟩

end Cryptopals.MD4D5HighLoop55
