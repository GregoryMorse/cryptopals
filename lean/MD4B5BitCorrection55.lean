import MD4SecondRound55
import MD4Path55Core
import MD4C6Bit32Correction55

set_option autoImplicit false

namespace Cryptopals.MD4B5BitCorrection55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4C6Bit32Correction55
open Cryptopals.MD4GeneralRepair55
open Cryptopals.MD4StateShift55

abbrev Word := BitVec 32

def mask16 : Word := (1 : Word) <<< 16
def mask18 : Word := (1 : Word) <<< 18

/-- A changed b3 bit affects the a4 choice term exactly where c3 and d3
    disagree. The same identity applies to an arbitrary mask of b3 bits. -/
theorem choose_xor_effect (b3 c3 d3 mask : Word) :
    choose (b3 ^^^ mask) c3 d3 =
      choose b3 c3 d3 ^^^ (mask &&& (c3 ^^^ d3)) := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_xor, BitVec.getLsbD_not,
    show decide (index < 32) = true by simp [within], Bool.true_and]
  cases b3.getLsbD index <;> cases c3.getLsbD index <;>
    cases d3.getLsbD index <;> cases mask.getLsbD index <;> rfl

theorem xor_clears_selected_ones (value mask : Word)
    (ones : value &&& mask = mask) :
    (value ^^^ mask) &&& mask = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have bit := congrArg (fun word : Word => word.getLsbD index) ones
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_xor] at bit ⊢
  cases hv : value.getLsbD index <;>
    cases hm : mask.getLsbD index <;> simp_all

theorem xor_selected_ones_eq_sub (value mask : Word)
    (ones : value &&& mask = mask) :
    value ^^^ mask = value - mask := by
  have cleared := xor_clears_selected_ones value mask ones
  have plus : (value ^^^ mask) + mask = value := by
    rw [add_disjoint_eq_xor _ _ cleared]
    apply BitVec.eq_of_getLsbD_eq_iff.mpr
    intro index within
    simp only [BitVec.getLsbD_xor]
    cases value.getLsbD index <;> cases mask.getLsbD index <;> rfl
  calc
    value ^^^ mask = ((value ^^^ mask) + mask) - mask := by simp
    _ = value - mask := by rw [plus]

/-- If c3 and d3 differ on every selected bit, the choice term toggles
    precisely that mask. The original choice bits determine the sign. -/
theorem choose_mask_add (b3 c3 d3 mask : Word)
    (effective : mask &&& (c3 ^^^ d3) = mask)
    (zero : choose b3 c3 d3 &&& mask = 0) :
    choose (b3 ^^^ mask) c3 d3 = choose b3 c3 d3 + mask := by
  rw [choose_xor_effect, effective, add_disjoint_eq_xor _ _ zero]

theorem choose_mask_sub (b3 c3 d3 mask : Word)
    (effective : mask &&& (c3 ^^^ d3) = mask)
    (ones : choose b3 c3 d3 &&& mask = mask) :
    choose (b3 ^^^ mask) c3 d3 = choose b3 c3 d3 - mask := by
  rw [choose_xor_effect, effective, xor_selected_ones_eq_sub _ _ ones]

/-- The first compensation word is determined by the change to the MD4
    choice term at the a4 step. This is the algebra behind the m11-to-m12
    coupling; no distributional or collision assumption is involved. -/
theorem repaired_m12_adjustment
    (a3 b3 c3 d3 m12 changedB3 : Word) :
    recoverFirstWord a3 changedB3 c3 d3
      (forwardFirst a3 b3 c3 d3 m12 3) 3 =
    m12 + choose b3 c3 d3 - choose changedB3 c3 d3 := by
  unfold recoverFirstWord forwardFirst
  rw [rotate_left_right_cancel _ 3 (by decide)]
  abel

theorem repaired_m12_of_choice_add
    (a3 b3 c3 d3 m12 mask : Word)
    (effective : mask &&& (c3 ^^^ d3) = mask)
    (zero : choose b3 c3 d3 &&& mask = 0) :
    recoverFirstWord a3 (b3 ^^^ mask) c3 d3
      (forwardFirst a3 b3 c3 d3 m12 3) 3 = m12 - mask := by
  rw [repaired_m12_adjustment, choose_mask_add b3 c3 d3 mask effective zero]
  abel

theorem repaired_m12_of_choice_sub
    (a3 b3 c3 d3 m12 mask : Word)
    (effective : mask &&& (c3 ^^^ d3) = mask)
    (ones : choose b3 c3 d3 &&& mask = mask) :
    recoverFirstWord a3 (b3 ^^^ mask) c3 d3
      (forwardFirst a3 b3 c3 d3 m12 3) 3 = m12 + mask := by
  rw [repaired_m12_adjustment, choose_mask_sub b3 c3 d3 mask effective ones]
  abel

/-- An increment at an isolated bit has no incoming carry and flips that bit.
    This statement is independent of all more-significant carries. -/
theorem add_isolated_bit_flips (value mask : Word) (index : Nat)
    (within : index < 32)
    (lowZero : mask.toNat % 2 ^ index = 0)
    (set : mask.getLsbD index = true) :
    (value + mask).getLsbD index = !value.getLsbD index := by
  have bound : value.toNat % 2 ^ index < 2 ^ index :=
    Nat.mod_lt _ (Nat.pow_pos (by decide))
  have noCarry : BitVec.carry index value mask false = false := by
    simp only [BitVec.carry, Bool.toNat_false, Nat.add_zero, lowZero]
    exact decide_eq_false (by omega)
  rw [BitVec.getLsbD_add within, set, noCarry]
  cases value.getLsbD index <;> rfl

/-- A decrement by the same isolated bit also flips that bit. -/
theorem sub_isolated_bit_flips (value mask : Word) (index : Nat)
    (within : index < 32)
    (lowZero : mask.toNat % 2 ^ index = 0)
    (set : mask.getLsbD index = true) :
    (value - mask).getLsbD index = !value.getLsbD index := by
  have add := add_isolated_bit_flips (value - mask) mask index within lowZero set
  rw [sub_add_cancel] at add
  cases ha : (value - mask).getLsbD index <;>
    cases hb : value.getLsbD index <;> simp_all

theorem rotate13_bit29 (value : Word) :
    (value.rotateLeft 13).getLsbD 29 = value.getLsbD 16 := by simp

theorem rotate13_bit31 (value : Word) :
    (value.rotateLeft 13).getLsbD 31 = value.getLsbD 18 := by simp

/-- Changing m12 by either sign of 2^16 always flips zero-based b5 bit 29. -/
theorem forward_b5_bit29_flips (a b c d word : Word) (add : Bool) :
    (forwardSecond a b c d (if add then word + mask16 else word - mask16) 13).getLsbD 29 =
      !(forwardSecond a b c d word 13).getLsbD 29 := by
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd :
      a + majority b c d + (word + mask16) + 0x5a827999 =
        preimage + mask16 := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub :
      a + majority b c d + (word - mask16) + 0x5a827999 =
        preimage - mask16 := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  cases add
  · change ((a + majority b c d + (word - mask16) + 0x5a827999).rotateLeft 13).getLsbD 29 =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 13).getLsbD 29
    rw [shiftedSub, rotate13_bit29, rotate13_bit29]
    exact sub_isolated_bit_flips preimage mask16 16 (by decide) (by decide) (by decide)
  · change ((a + majority b c d + (word + mask16) + 0x5a827999).rotateLeft 13).getLsbD 29 =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 13).getLsbD 29
    rw [shiftedAdd, rotate13_bit29, rotate13_bit29]
    exact add_isolated_bit_flips preimage mask16 16 (by decide) (by decide) (by decide)

/-- Changing m12 by either sign of 2^18 always flips zero-based b5 bit 31. -/
theorem forward_b5_bit31_flips (a b c d word : Word) (add : Bool) :
    (forwardSecond a b c d (if add then word + mask18 else word - mask18) 13).getLsbD 31 =
      !(forwardSecond a b c d word 13).getLsbD 31 := by
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd :
      a + majority b c d + (word + mask18) + 0x5a827999 =
        preimage + mask18 := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub :
      a + majority b c d + (word - mask18) + 0x5a827999 =
        preimage - mask18 := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  cases add
  · change ((a + majority b c d + (word - mask18) + 0x5a827999).rotateLeft 13).getLsbD 31 =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 13).getLsbD 31
    rw [shiftedSub, rotate13_bit31, rotate13_bit31]
    exact sub_isolated_bit_flips preimage mask18 18 (by decide) (by decide) (by decide)
  · change ((a + majority b c d + (word + mask18) + 0x5a827999).rotateLeft 13).getLsbD 31 =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 13).getLsbD 31
    rw [shiftedAdd, rotate13_bit31, rotate13_bit31]
    exact add_isolated_bit_flips preimage mask18 18 (by decide) (by decide) (by decide)

/-- The general m11 repair reaches the b5 bit whenever its repaired m12
    differs by a signed 2^16. No assumption on the other 31 preimage bits. -/
theorem change_m11_flips_b5_bit29 (block : Vector Word 16) (newWord : Word)
    (add : Bool)
    (delta : (changeM11 block newWord)[12] =
      if add then block[12] + mask16 else block[12] - mask16) :
    (secondPrefix (changeM11 block newWord) 4)[1].getLsbD 29 =
      !(secondPrefix block 4)[1].getLsbD 29 := by
  have original : (secondPrefix block 4)[1] =
      forwardSecond (secondPrefix block 3)[0] (secondPrefix block 3)[1]
        (secondPrefix block 3)[2] (secondPrefix block 3)[3] block[12] 13 := by
    change (Cryptopals.MD4.roundStep (secondPrefix block 3) 1 3 block)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix block 3) block 3
  rw [change_m11_b5_exact_word, original, delta]
  exact forward_b5_bit29_flips _ _ _ _ _ add

theorem change_m11_flips_b5_bit31 (block : Vector Word 16) (newWord : Word)
    (add : Bool)
    (delta : (changeM11 block newWord)[12] =
      if add then block[12] + mask18 else block[12] - mask18) :
    (secondPrefix (changeM11 block newWord) 4)[1].getLsbD 31 =
      !(secondPrefix block 4)[1].getLsbD 31 := by
  have original : (secondPrefix block 4)[1] =
      forwardSecond (secondPrefix block 3)[0] (secondPrefix block 3)[1]
        (secondPrefix block 3)[2] (secondPrefix block 3)[3] block[12] 13 := by
    change (Cryptopals.MD4.roundStep (secondPrefix block 3) 1 3 block)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix block 3) block 3
  rw [change_m11_b5_exact_word, original, delta]
  exact forward_b5_bit31_flips _ _ _ _ _ add

def generatedBlock : Vector Word 16 := Cryptopals.MD4Path55.generatedBlock

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
/-- The signed m11 changes in the generated fixture create exactly the
    isolated m12 deltas needed by the general b5 theorems. -/
theorem generated_bit29_m12_delta :
    (changeM11 generatedBlock (generatedBlock[11] ^^^ 0x20000000))[12] =
      generatedBlock[12] - mask16 := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem generated_bit31_m12_delta :
    (changeM11 generatedBlock (generatedBlock[11] ^^^ 0x40000000))[12] =
      generatedBlock[12] + mask18 := by
  decide +kernel

theorem generated_bit29_b5_flips :
    (secondPrefix (changeM11 generatedBlock
      (generatedBlock[11] ^^^ 0x20000000)) 4)[1].getLsbD 29 =
      !(secondPrefix generatedBlock 4)[1].getLsbD 29 := by
  exact change_m11_flips_b5_bit29 generatedBlock
    (generatedBlock[11] ^^^ 0x20000000) false generated_bit29_m12_delta

theorem generated_bit31_b5_flips :
    (secondPrefix (changeM11 generatedBlock
      (generatedBlock[11] ^^^ 0x40000000)) 4)[1].getLsbD 31 =
      !(secondPrefix generatedBlock 4)[1].getLsbD 31 := by
  exact change_m11_flips_b5_bit31 generatedBlock
    (generatedBlock[11] ^^^ 0x40000000) true generated_bit31_m12_delta

/-- Later backward-solved first-round words never rewrite the first repair
    word. This connects the local inverse equation to the complete repair. -/
theorem repair_keeps_first_compensation
    (state : Cryptopals.MD4.State) (block : Vector Word 16)
    (start : Fin 12) (targets : Fin 16 → Word)
    (count : Nat) (one : 1 ≤ count) (limit : count ≤ 4) :
    (repairFollowing state block start targets count)[start.val + 1] =
      (repairFollowing state block start targets 1)[start.val + 1] := by
  induction count with
  | zero => omega
  | succ count ih =>
    by_cases zero : count = 0
    · subst count
      rfl
    · rw [repair_succ state block start targets count (by omega)]
      unfold forceFirstRoundStep
      have different :
          Cryptopals.MD4.wordIndex 0 (start.val + 1 + count) ≠
            start.val + 1 := by
        simp [Cryptopals.MD4.wordIndex]
        omega
      rw [rewrite_preserves_other_word _ ⟨0, by decide⟩
        ⟨start.val + 1 + count, by omega⟩ _
        ⟨start.val + 1, by omega⟩ different]
      exact ih (by omega) (by omega)

/-- The forced word is exactly the inverse of the requested step output. -/
theorem force_step_word_exact
    (state : Cryptopals.MD4.State) (block : Vector Word 16)
    (step : Fin 16) (target : Word) :
    (forceFirstRoundStep state block step target)[step.val] =
      recoverFirstWord
        (firstRoundPrefix state block step.val)[0]
        (firstRoundPrefix state block step.val)[1]
        (firstRoundPrefix state block step.val)[2]
        (firstRoundPrefix state block step.val)[3]
        target (Cryptopals.MD4.shift 0 step.val) := by
  unfold forceFirstRoundStep
  rw [← first_round_read _ step.val step.isLt]
  exact input_word_after_rewrite block ⟨0, by decide⟩ step _

/-- In the actual four-word repair, m12 is the inverse word that restores
    the original a4 output after changing m11. -/
theorem change_m11_m12_exact (block : Vector Word 16) (newWord : Word) :
    let changed := rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩ newWord
    (changeM11 block newWord)[12] =
      recoverFirstWord
        (firstRoundPrefix Cryptopals.MD4.initial changed 12)[0]
        (firstRoundPrefix Cryptopals.MD4.initial changed 12)[1]
        (firstRoundPrefix Cryptopals.MD4.initial changed 12)[2]
        (firstRoundPrefix Cryptopals.MD4.initial changed 12)[3]
        (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] 3 := by
  dsimp only
  unfold changeM11 modifyAndRepair
  rw [repair_keeps_first_compensation Cryptopals.MD4.initial _
    ⟨11, by decide⟩ _ 4 (by decide) (by decide)]
  rw [repair_succ Cryptopals.MD4.initial _ ⟨11, by decide⟩ _ 0 (by decide)]
  change (forceFirstRoundStep Cryptopals.MD4.initial
    (rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩ newWord)
    ⟨12, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 13)[1])[12] = _
  simpa [Cryptopals.MD4.shift] using force_step_word_exact
    Cryptopals.MD4.initial
    (rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩ newWord)
    ⟨12, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 13)[1]

/-- A first-round step changes only its current output register. -/
theorem next_prefix_other_coords (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (steps : Nat) :
    (firstRoundPrefix state block (steps + 1))[0] =
      (firstRoundPrefix state block steps)[3] ∧
    (firstRoundPrefix state block (steps + 1))[2] =
      (firstRoundPrefix state block steps)[1] ∧
    (firstRoundPrefix state block (steps + 1))[3] =
      (firstRoundPrefix state block steps)[2] := by
  rw [first_prefix_succ_is_shift]
  exact ⟨rfl, rfl, rfl⟩

/-- Since m0 through m10 are untouched, changing m11 alters only b3 in
    the state supplied to the m12/a4 step. -/
theorem changed_m11_prefix12_only_b3 (block : Vector Word 16) (newWord : Word) :
    let changed := rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩ newWord
    (firstRoundPrefix Cryptopals.MD4.initial changed 12)[0] =
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[0] ∧
    (firstRoundPrefix Cryptopals.MD4.initial changed 12)[2] =
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[2] ∧
    (firstRoundPrefix Cryptopals.MD4.initial changed 12)[3] =
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[3] := by
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩ newWord
  have before : firstRoundPrefix Cryptopals.MD4.initial changed 11 =
      firstRoundPrefix Cryptopals.MD4.initial block 11 := by
    exact prefix_rewrite_preserves_before Cryptopals.MD4.initial block
      ⟨11, by decide⟩ newWord 11 (by decide)
  have changedCoords := next_prefix_other_coords Cryptopals.MD4.initial changed 11
  have originalCoords := next_prefix_other_coords Cryptopals.MD4.initial block 11
  exact ⟨changedCoords.1.trans (by rw [before, ← originalCoords.1]),
    changedCoords.2.1.trans (by rw [before, ← originalCoords.2.1]),
    changedCoords.2.2.trans (by rw [before, ← originalCoords.2.2])⟩

/-- Exact arbitrary-block coupling on the full MD4 trace: the repaired
    m12 absorbs precisely the old-to-new change of the a4 choice term. -/
theorem change_m11_m12_choice_formula (block : Vector Word 16)
    (newWord : Word) :
    let oldState := firstRoundPrefix Cryptopals.MD4.initial block 12
    let changed := rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩ newWord
    let newB3 := (firstRoundPrefix Cryptopals.MD4.initial changed 12)[1]
    (changeM11 block newWord)[12] =
      block[12] + choose oldState[1] oldState[2] oldState[3] -
        choose newB3 oldState[2] oldState[3] := by
  dsimp only
  have exactWord := change_m11_m12_exact block newWord
  dsimp only at exactWord
  obtain ⟨sameA3, sameC3, sameD3⟩ :=
    changed_m11_prefix12_only_b3 block newWord
  rw [sameA3, sameC3, sameD3] at exactWord
  have target : (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] =
      forwardFirst (firstRoundPrefix Cryptopals.MD4.initial block 12)[0]
        (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
        (firstRoundPrefix Cryptopals.MD4.initial block 12)[2]
        (firstRoundPrefix Cryptopals.MD4.initial block 12)[3]
        block[12] 3 := by
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 12) 0 12 block)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      first_round_step_output
        (firstRoundPrefix Cryptopals.MD4.initial block 12) block 12
  rw [target] at exactWord
  exact exactWord.trans (repaired_m12_adjustment _ _ _ _ _ _)

/-- The two b3 bits changed by the generated m11 bit-30 carry case. -/
def mask17_18 : Word := 0x60000

def b3Before (block : Vector Word 16) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]

def b3After (block : Vector Word 16) (newWord : Word) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial
    (rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩ newWord) 12)[1]

def c3Before (block : Vector Word 16) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 12)[2]

def d3Before (block : Vector Word 16) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 12)[3]

/-- Only the selected bits where the c3/d3 branches differ alter the a4
    choice term; an originally set effective mask makes the change negative. -/
theorem choose_mask_effect_sub (b3 c3 d3 changedMask effectMask : Word)
    (effective : changedMask &&& (c3 ^^^ d3) = effectMask)
    (ones : choose b3 c3 d3 &&& effectMask = effectMask) :
    choose (b3 ^^^ changedMask) c3 d3 =
      choose b3 c3 d3 - effectMask := by
  rw [choose_xor_effect, effective, xor_selected_ones_eq_sub _ _ ones]

/-- Full-trace b5 bit-29 correction from explicit b3 and a4 selector guards,
    without assuming the repaired m12 delta as a premise. -/
theorem change_m11_b5_bit29_from_selector_guards
    (block : Vector Word 16) (newWord : Word)
    (b3Mask : b3After block newWord = b3Before block ^^^ mask16)
    (effective : mask16 &&& (c3Before block ^^^ d3Before block) = mask16)
    (zero : choose (b3Before block) (c3Before block) (d3Before block) &&&
      mask16 = 0) :
    (secondPrefix (changeM11 block newWord) 4)[1].getLsbD 29 =
      !(secondPrefix block 4)[1].getLsbD 29 := by
  have formula : (changeM11 block newWord)[12] =
      block[12] + choose (b3Before block) (c3Before block) (d3Before block) -
        choose (b3After block newWord) (c3Before block) (d3Before block) := by
    simpa only [b3Before, b3After, c3Before, d3Before] using
      change_m11_m12_choice_formula block newWord
  rw [b3Mask, choose_mask_add _ _ _ _ effective zero] at formula
  have delta : (changeM11 block newWord)[12] = block[12] - mask16 := by
    calc
      _ = block[12] + choose (b3Before block) (c3Before block) (d3Before block) -
          (choose (b3Before block) (c3Before block) (d3Before block) + mask16) := formula
      _ = block[12] - mask16 := by abel
  exact change_m11_flips_b5_bit29 block newWord false delta

/-- The carry case: b3 bits 17 and 18 change, but c3/d3 select only bit 18
    in the a4 choice term, giving the signed m12 change and b5 bit-31 flip. -/
theorem change_m11_b5_bit31_from_selector_guards
    (block : Vector Word 16) (newWord : Word)
    (b3Mask : b3After block newWord = b3Before block ^^^ mask17_18)
    (effective : mask17_18 &&& (c3Before block ^^^ d3Before block) = mask18)
    (ones : choose (b3Before block) (c3Before block) (d3Before block) &&&
      mask18 = mask18) :
    (secondPrefix (changeM11 block newWord) 4)[1].getLsbD 31 =
      !(secondPrefix block 4)[1].getLsbD 31 := by
  have formula : (changeM11 block newWord)[12] =
      block[12] + choose (b3Before block) (c3Before block) (d3Before block) -
        choose (b3After block newWord) (c3Before block) (d3Before block) := by
    simpa only [b3Before, b3After, c3Before, d3Before] using
      change_m11_m12_choice_formula block newWord
  rw [b3Mask, choose_mask_effect_sub _ _ _ _ _ effective ones] at formula
  have delta : (changeM11 block newWord)[12] = block[12] + mask18 := by
    calc
      _ = block[12] + choose (b3Before block) (c3Before block) (d3Before block) -
          (choose (b3Before block) (c3Before block) (d3Before block) - mask18) := formula
      _ = block[12] + mask18 := by abel
  exact change_m11_flips_b5_bit31 block newWord true delta

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
/-- The generated block satisfies every selector guard for the bit-29 route. -/
theorem generated_bit29_selector_guards :
    b3After generatedBlock (generatedBlock[11] ^^^ 0x20000000) =
      b3Before generatedBlock ^^^ mask16 ∧
    mask16 &&& (c3Before generatedBlock ^^^ d3Before generatedBlock) = mask16 ∧
    choose (b3Before generatedBlock) (c3Before generatedBlock)
      (d3Before generatedBlock) &&& mask16 = 0 := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
/-- The generated block satisfies the distinct carry-case selector guards. -/
theorem generated_bit31_selector_guards :
    b3After generatedBlock (generatedBlock[11] ^^^ 0x40000000) =
      b3Before generatedBlock ^^^ mask17_18 ∧
    mask17_18 &&& (c3Before generatedBlock ^^^ d3Before generatedBlock) = mask18 ∧
    choose (b3Before generatedBlock) (c3Before generatedBlock)
      (d3Before generatedBlock) &&& mask18 = mask18 := by
  decide +kernel

theorem generated_bit29_from_guards :
    (secondPrefix (changeM11 generatedBlock
      (generatedBlock[11] ^^^ 0x20000000)) 4)[1].getLsbD 29 =
      !(secondPrefix generatedBlock 4)[1].getLsbD 29 := by
  exact change_m11_b5_bit29_from_selector_guards generatedBlock
    (generatedBlock[11] ^^^ 0x20000000)
    generated_bit29_selector_guards.1
    generated_bit29_selector_guards.2.1
    generated_bit29_selector_guards.2.2

theorem generated_bit31_from_guards :
    (secondPrefix (changeM11 generatedBlock
      (generatedBlock[11] ^^^ 0x40000000)) 4)[1].getLsbD 31 =
      !(secondPrefix generatedBlock 4)[1].getLsbD 31 := by
  exact change_m11_b5_bit31_from_selector_guards generatedBlock
    (generatedBlock[11] ^^^ 0x40000000)
    generated_bit31_selector_guards.1
    generated_bit31_selector_guards.2.1
    generated_bit31_selector_guards.2.2

end Cryptopals.MD4B5BitCorrection55
