import MD4C6Bit32Correction55

set_option autoImplicit false

namespace Cryptopals.MD4C5Bit32Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4C6Bit32Correction55
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4StateShift55

abbrev Word := BitVec 32

/-- Naito Table 3 increments paper bit 11 of m14, which becomes bit 21
    (zero-based) of c4 after the first-round rotation. -/
def mask21 : Word := (1 : Word) <<< 21

private theorem rotateLeft_onehot_10_to_21 :
    (((1 : Word) <<< 10).rotateLeft 11) = mask21 := by
  decide +kernel

private theorem rotateLeft_bit_10_to_21 (value : Word) :
    (value.rotateLeft 11).getLsbD 21 = value.getLsbD 10 := by
  simp

/-- The m14 input bit 10 becomes c4 bit 21 after MD4's rotation 11.
    A zero original output bit makes the increment carry-free. -/
theorem rotate11_increment_at10 (value : Word)
    (outputZero : value.rotateLeft 11 &&& mask21 = 0) :
    (value + ((1 : Word) <<< 10)).rotateLeft 11 =
      value.rotateLeft 11 + mask21 := by
  have inputBitZero : value.getLsbD 10 = false := by
    have h := BitVec.and_twoPow (value.rotateLeft 11) 21
    change value.rotateLeft 11 &&& BitVec.twoPow 32 21 = 0 at outputZero
    rw [outputZero] at h
    by_cases hb : value.getLsbD 10 = true
    · simp only [rotateLeft_bit_10_to_21, hb, ↓reduceIte] at h
      have nonzero : BitVec.twoPow 32 21 ≠ 0 := by decide
      exact (nonzero h.symm).elim
    · cases hbit : value.getLsbD 10 <;> simp_all
  have inputZero : value &&& ((1 : Word) <<< 10) = 0 := by
    change value &&& BitVec.twoPow 32 10 = 0
    have h := BitVec.and_twoPow value 10
    simp only [inputBitZero] at h
    exact h
  rw [add_disjoint_eq_xor value _ inputZero,
    rotateLeft_xor_11, rotateLeft_onehot_10_to_21]
  exact (add_disjoint_eq_xor (value.rotateLeft 11) mask21 outputZero).symm

theorem first_step_m14_increment (a b c d word : Word)
    (c4Zero : forwardFirst a b c d word 11 &&& mask21 = 0) :
    forwardFirst a b c d (word + ((1 : Word) <<< 10)) 11 =
      forwardFirst a b c d word 11 + mask21 := by
  unfold forwardFirst at *
  have h := rotate11_increment_at10 (a + choose b c d + word) c4Zero
  simpa only [BitVec.add_assoc] using h

private theorem majority_second_xor_guard (b c d mask : Word)
    (same : b &&& mask = d &&& mask) :
    majority b (c ^^^ mask) d = majority b c d := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hs := congrArg (fun word : Word => word.getLsbD i) same
  simp only [BitVec.getLsbD_and] at hs
  simp only [majority, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_xor]
  cases hb : b.getLsbD i <;> cases hc : c.getLsbD i <;>
    cases hd : d.getLsbD i <;> cases hm : mask.getLsbD i <;> simp_all

private theorem majority_third_xor_guard (b c d mask : Word)
    (same : b &&& mask = c &&& mask) :
    majority b c (d ^^^ mask) = majority b c d := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hs := congrArg (fun word : Word => word.getLsbD i) same
  simp only [BitVec.getLsbD_and] at hs
  simp only [majority, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_xor]
  cases hb : b.getLsbD i <;> cases hc : c.getLsbD i <;>
    cases hd : d.getLsbD i <;> cases hm : mask.getLsbD i <;> simp_all

/-- Matching d4/a4 bits make the c4 selector change invisible to b4. -/
theorem b4_unchanged (b3 c4 d4 a4 m15 : Word)
    (c4Zero : c4 &&& mask21 = 0)
    (branchesEqual : d4 &&& mask21 = a4 &&& mask21) :
    forwardFirst b3 (c4 + mask21) d4 a4 m15 19 =
      forwardFirst b3 c4 d4 a4 m15 19 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor c4 mask21 c4Zero]
  rw [choose_selector_xor_guard c4 d4 a4 mask21 branchesEqual]

/-- Matching b4/d4 bits make the c4 input change invisible to a5. -/
theorem a5_unchanged (a4 b4 c4 d4 m0 : Word)
    (c4Zero : c4 &&& mask21 = 0)
    (branchesEqual : b4 &&& mask21 = d4 &&& mask21) :
    forwardSecond a4 b4 (c4 + mask21) d4 m0 3 =
      forwardSecond a4 b4 c4 d4 m0 3 := by
  unfold forwardSecond forwardWord
  rw [add_disjoint_eq_xor c4 mask21 c4Zero]
  rw [majority_second_xor_guard b4 c4 d4 mask21 branchesEqual]

/-- Matching a5/b4 bits make the c4 input change invisible to d5. -/
theorem d5_unchanged (d4 a5 b4 c4 m4 : Word)
    (c4Zero : c4 &&& mask21 = 0)
    (branchesEqual : a5 &&& mask21 = b4 &&& mask21) :
    forwardSecond d4 a5 b4 (c4 + mask21) m4 5 =
      forwardSecond d4 a5 b4 c4 m4 5 := by
  unfold forwardSecond forwardWord
  rw [add_disjoint_eq_xor c4 mask21 c4Zero]
  rw [majority_third_xor_guard a5 b4 c4 mask21 branchesEqual]

private theorem no_carry_to_bit21 (value : Word) :
    BitVec.carry 21 value mask21 false = false := by
  have h : mask21.toNat % 2^21 = 0 := by decide
  have bound : value.toNat % 2^21 < 2^21 := Nat.mod_lt _ (by decide)
  simp only [BitVec.carry, Bool.toNat_false, Nat.add_zero, h]
  exact decide_eq_false (by omega)

private theorem carry_to_bit22 (value : Word)
    (set : value.getLsbD 21 = true) :
    BitVec.carry 22 value mask21 false = true := by
  rw [BitVec.carry_succ 21]
  have bit : mask21.getLsbD 21 = true := by decide
  rw [set, bit, no_carry_to_bit21]
  decide

/-- Adding paper bit 22 toggles the next bit when the lower bit is set.
    This is the carry that Table 3 relies on to reach c5 bit 32. -/
theorem add_mask21_flips_bit22 (value : Word)
    (set : value.getLsbD 21 = true) :
    (value + mask21).getLsbD 22 = !value.getLsbD 22 := by
  rw [BitVec.getLsbD_add (by decide)]
  have bit : mask21.getLsbD 22 = false := by decide
  rw [bit, carry_to_bit22 value set]
  cases value.getLsbD 22 <;> rfl

theorem rotate9_bit30 (value : Word) :
    (value.rotateLeft 9).getLsbD 30 = value.getLsbD 21 := by
  simp

/-- The Table 3 carry condition `c5,31 = 1` is paper one-based bit 31,
    or zero-based bit 30 of the rotated output. -/
theorem c5_first_word_increment_flips_high
    (a b c d word : Word)
    (carryGuard : (forwardSecond a b c d word 9).getLsbD 30 = true) :
    (forwardSecond (a + mask21) b c d word 9).getLsbD 31 =
      !(forwardSecond a b c d word 9).getLsbD 31 := by
  let preimage := a + majority b c d + word + 0x5a827999
  have set : preimage.getLsbD 21 = true := by
    simpa only [preimage, forwardSecond, forwardWord, rotate9_bit30]
      using carryGuard
  have shifted :
      (a + mask21) + majority b c d + word + 0x5a827999 =
        preimage + mask21 := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  simp only [forwardSecond, forwardWord, shifted, rotate9_high_bit]
  exact add_mask21_flips_bit22 preimage set

/-- Exactly the extra paper-bit-22 equalities and paper-bit-31 carry
    condition needed by Naito's Table 3 local correction. -/
def table3Prepared (b3 c4 d4 a4 m15 m0 m4 m8 : Word) : Prop :=
  let b4 := forwardFirst b3 c4 d4 a4 m15 19
  let a5 := forwardSecond a4 b4 c4 d4 m0 3
  let d5 := forwardSecond d4 a5 b4 c4 m4 5
  let c5 := forwardSecond c4 d5 a5 b4 m8 9
  c4 &&& mask21 = 0 ∧
    d4 &&& mask21 = a4 &&& mask21 ∧
    b4 &&& mask21 = d4 &&& mask21 ∧
    a5 &&& mask21 = b4 &&& mask21 ∧
    c5.getLsbD 30 = true

/-- Table 3's m14 increment preserves b4, a5 and d5, then flips c5's
    high bit through the deliberately set lower carry bit. -/
theorem table3_local_correction (b3 c4 d4 a4 m15 m0 m4 m8 : Word)
    (prepared : table3Prepared b3 c4 d4 a4 m15 m0 m4 m8) :
    let b4 := forwardFirst b3 c4 d4 a4 m15 19
    let a5 := forwardSecond a4 b4 c4 d4 m0 3
    let d5 := forwardSecond d4 a5 b4 c4 m4 5
    let c5 := forwardSecond c4 d5 a5 b4 m8 9
    let c4' := c4 + mask21
    let b4' := forwardFirst b3 c4' d4 a4 m15 19
    let a5' := forwardSecond a4 b4' c4' d4 m0 3
    let d5' := forwardSecond d4 a5' b4' c4' m4 5
    let c5' := forwardSecond c4' d5' a5' b4' m8 9
    b4' = b4 ∧ a5' = a5 ∧ d5' = d5 ∧
      c5'.getLsbD 31 = !c5.getLsbD 31 := by
  rcases prepared with ⟨c4Zero, d4a4, b4d4, a5b4, carryGuard⟩
  let b4 := forwardFirst b3 c4 d4 a4 m15 19
  let a5 := forwardSecond a4 b4 c4 d4 m0 3
  let d5 := forwardSecond d4 a5 b4 c4 m4 5
  let c5 := forwardSecond c4 d5 a5 b4 m8 9
  let c4' := c4 + mask21
  let b4' := forwardFirst b3 c4' d4 a4 m15 19
  let a5' := forwardSecond a4 b4' c4' d4 m0 3
  let d5' := forwardSecond d4 a5' b4' c4' m4 5
  let c5' := forwardSecond c4' d5' a5' b4' m8 9
  have hb4 : b4' = b4 := b4_unchanged b3 c4 d4 a4 m15 c4Zero d4a4
  have ha5 : a5' = a5 := by
    change forwardSecond a4 b4' c4' d4 m0 3 = a5
    rw [hb4]
    exact a5_unchanged a4 b4 c4 d4 m0 c4Zero b4d4
  have hd5 : d5' = d5 := by
    change forwardSecond d4 a5' b4' c4' m4 5 = d5
    rw [ha5, hb4]
    exact d5_unchanged d4 a5 b4 c4 m4 c4Zero a5b4
  have hc5 : c5'.getLsbD 31 = !c5.getLsbD 31 := by
    change (forwardSecond c4' d5' a5' b4' m8 9).getLsbD 31 =
      !(forwardSecond c4 d5 a5 b4 m8 9).getLsbD 31
    rw [hd5, ha5, hb4]
    exact c5_first_word_increment_flips_high c4 d5 a5 b4 m8 carryGuard
  change b4' = b4 ∧ a5' = a5 ∧ d5' = d5 ∧
    c5'.getLsbD 31 = !c5.getLsbD 31
  exact ⟨hb4, ha5, hd5, hc5⟩

/-- The exact single-word assignment in Naito's Table 3. -/
def table3Correction (block : Vector Word 16) : Vector Word 16 :=
  rewriteWord block ⟨0, by decide⟩ ⟨14, by decide⟩
    (block[14] + ((1 : Word) <<< 10))

/-- Reverse Table 3 on the certified generated collision to expose a
    concrete prepared branch with all the advertised guards. -/
def preparedBlock : Vector Word 16 :=
  rewriteWord generatedBlock ⟨0, by decide⟩ ⟨14, by decide⟩
    (generatedBlock[14] - ((1 : Word) <<< 10))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_fixture_guards :
    (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 15)[1] &&&
      mask21 = 0 ∧
    (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 14)[1] &&&
      mask21 =
      (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 13)[1] &&&
        mask21 ∧
    (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 16)[1] &&&
      mask21 =
      (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 14)[1] &&&
        mask21 ∧
    (secondPrefix preparedBlock 1)[1] &&& mask21 =
      (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 16)[1] &&&
        mask21 ∧
    (secondPrefix preparedBlock 3)[1].getLsbD 30 = true ∧
    (secondPrefix preparedBlock 3)[1].getLsbD 31 ≠
      (secondPrefix preparedBlock 2)[1].getLsbD 31 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_fixture_round_trip :
    table3Correction preparedBlock = generatedBlock := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
/-- Table 3's `c5_new = c5 + 1_31` is not a universal full-word identity:
    a rotated carry changes another bit even on this prepared collision. -/
theorem table3_full_word_equation_counterexample :
    (secondPrefix (table3Correction preparedBlock) 3)[1] ≠
      (secondPrefix preparedBlock 3)[1] + ((1 : Word) <<< 30) := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_fixture_c5_bit32_correct :
    (secondPrefix (table3Correction preparedBlock) 3)[1].getLsbD 31 =
      (secondPrefix (table3Correction preparedBlock) 2)[1].getLsbD 31 := by
  decide +kernel

def c4Word (block : Vector Word 16) : Word :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 14
  forwardFirst prior[0] prior[1] prior[2] prior[3] block[14] 11

def b4Word (block : Vector Word 16) : Word :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 14
  forwardFirst prior[3] (c4Word block) prior[1] prior[2] block[15] 19

def a5Word (block : Vector Word 16) : Word :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 14
  forwardSecond prior[2] (b4Word block) (c4Word block) prior[1]
    block[0] 3

def d5Word (block : Vector Word 16) : Word :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 14
  forwardSecond prior[1] (a5Word block) (b4Word block) (c4Word block)
    block[4] 5

def c5Word (block : Vector Word 16) : Word :=
  forwardSecond (c4Word block) (d5Word block) (a5Word block)
    (b4Word block) block[8] 9

theorem c4_trace (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial block 15)[1] = c4Word block := by
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial block 14) 0 14 block)[1] = _
  rw [first_round_step_output]
  rw [first_round_read block 14 (by decide)]
  rfl

theorem b4_trace (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[1] = b4Word block := by
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial block 15) 0 15 block)[1] = _
  rw [first_round_step_output]
  rw [first_round_read block 15 (by decide)]
  rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 14,
    c4_trace block]
  unfold b4Word c4Word
  generalize hs : firstRoundPrefix Cryptopals.MD4.initial block 14 = prior
  rfl

theorem first_state_trace (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial block 16 =
      let prior := firstRoundPrefix Cryptopals.MD4.initial block 14
      (⟨#[prior[2], b4Word block, c4Word block, prior[1]], by rfl⟩ :
        Cryptopals.MD4.State) := by
  rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 15,
    b4_trace block,
    first_prefix_succ_is_shift Cryptopals.MD4.initial block 14,
    c4_trace block]
  unfold b4Word c4Word
  generalize hs : firstRoundPrefix Cryptopals.MD4.initial block 14 = prior
  rfl

private theorem second_prefix_succ_shift (block : Vector Word 16)
    (step : Nat) :
    secondPrefix block (step + 1) =
      shiftState (secondPrefix block step) (secondPrefix block (step + 1))[1] := by
  exact round_step_is_shift (secondPrefix block step) block 1 step

theorem a5_trace (block : Vector Word 16) :
    (secondPrefix block 1)[1] = a5Word block := by
  change (Cryptopals.MD4.roundStep (secondPrefix block 0) 1 0 block)[1] = _
  rw [second_round_step_output]
  rw [show inputWord block 1 0 = block[0] by
    simp [inputWord, Cryptopals.MD4.wordIndex]]
  change forwardSecond
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[0]
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[2]
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[3]
    block[0] 3 = a5Word block
  rw [first_state_trace block]
  unfold a5Word b4Word c4Word
  generalize hs : firstRoundPrefix Cryptopals.MD4.initial block 14 = prior
  rfl

theorem d5_trace (block : Vector Word 16) :
    (secondPrefix block 2)[1] = d5Word block := by
  change (Cryptopals.MD4.roundStep (secondPrefix block 1) 1 1 block)[1] = _
  rw [second_round_step_output]
  rw [show inputWord block 1 1 = block[4] by
    simp [inputWord, Cryptopals.MD4.wordIndex]]
  rw [second_prefix_succ_shift block 0, a5_trace block]
  change forwardSecond
    (shiftState (firstRoundPrefix Cryptopals.MD4.initial block 16)
      (a5Word block))[0]
    (shiftState (firstRoundPrefix Cryptopals.MD4.initial block 16)
      (a5Word block))[1]
    (shiftState (firstRoundPrefix Cryptopals.MD4.initial block 16)
      (a5Word block))[2]
    (shiftState (firstRoundPrefix Cryptopals.MD4.initial block 16)
      (a5Word block))[3]
    block[4] 5 = d5Word block
  rw [first_state_trace block]
  unfold d5Word a5Word b4Word c4Word
  generalize hs : firstRoundPrefix Cryptopals.MD4.initial block 14 = prior
  rfl

theorem c5_trace (block : Vector Word 16) :
    (secondPrefix block 3)[1] = c5Word block := by
  change (Cryptopals.MD4.roundStep (secondPrefix block 2) 1 2 block)[1] = _
  rw [second_round_step_output]
  rw [show inputWord block 1 2 = block[8] by
    simp [inputWord, Cryptopals.MD4.wordIndex]]
  rw [second_prefix_succ_shift block 1, d5_trace block,
    second_prefix_succ_shift block 0, a5_trace block]
  change forwardSecond
    (shiftState (shiftState
      (firstRoundPrefix Cryptopals.MD4.initial block 16)
      (a5Word block)) (d5Word block))[0]
    (shiftState (shiftState
      (firstRoundPrefix Cryptopals.MD4.initial block 16)
      (a5Word block)) (d5Word block))[1]
    (shiftState (shiftState
      (firstRoundPrefix Cryptopals.MD4.initial block 16)
      (a5Word block)) (d5Word block))[2]
    (shiftState (shiftState
      (firstRoundPrefix Cryptopals.MD4.initial block 16)
      (a5Word block)) (d5Word block))[3]
    block[8] 9 = c5Word block
  rw [first_state_trace block]
  unfold c5Word d5Word a5Word b4Word c4Word
  generalize hs : firstRoundPrefix Cryptopals.MD4.initial block 14 = prior
  rfl

theorem correction_prefix14 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (table3Correction block) 14 =
      firstRoundPrefix Cryptopals.MD4.initial block 14 := by
  exact prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _ 14 (by decide)

theorem correction_word14 (block : Vector Word 16) :
    (table3Correction block)[14] = block[14] + ((1 : Word) <<< 10) := by
  simp [table3Correction, rewriteWord, Cryptopals.MD4.wordIndex]

theorem correction_other_word (block : Vector Word 16) (other : Fin 16)
    (different : other.val ≠ 14) :
    (table3Correction block)[other.val] = block[other.val] := by
  exact rewrite_preserves_other_word _ _ _ _ other
    (by simpa [table3Correction, Cryptopals.MD4.wordIndex] using different.symm)

theorem correction_c4 (block : Vector Word 16)
    (c4Zero : c4Word block &&& mask21 = 0) :
    c4Word (table3Correction block) = c4Word block + mask21 := by
  unfold c4Word at *
  rw [correction_prefix14, correction_word14]
  exact first_step_m14_increment _ _ _ _ _ c4Zero

theorem correction_b4 (block : Vector Word 16)
    (c4Zero : c4Word block &&& mask21 = 0)
    (d4a4 :
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask21 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] &&& mask21) :
    b4Word (table3Correction block) = b4Word block := by
  unfold b4Word
  rw [correction_prefix14, correction_c4 block c4Zero,
    correction_other_word block ⟨15, by decide⟩ (by decide)]
  exact b4_unchanged _ _ _ _ _ c4Zero d4a4

theorem correction_a5 (block : Vector Word 16)
    (c4Zero : c4Word block &&& mask21 = 0)
    (d4a4 :
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask21 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] &&& mask21)
    (b4d4 : b4Word block &&& mask21 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask21) :
    a5Word (table3Correction block) = a5Word block := by
  unfold a5Word
  rw [correction_prefix14, correction_b4 block c4Zero d4a4,
    correction_c4 block c4Zero,
    correction_other_word block ⟨0, by decide⟩ (by decide)]
  exact a5_unchanged _ _ _ _ _ c4Zero b4d4

theorem correction_d5 (block : Vector Word 16)
    (c4Zero : c4Word block &&& mask21 = 0)
    (d4a4 :
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask21 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] &&& mask21)
    (b4d4 : b4Word block &&& mask21 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask21)
    (a5b4 : a5Word block &&& mask21 = b4Word block &&& mask21) :
    d5Word (table3Correction block) = d5Word block := by
  unfold d5Word
  rw [correction_prefix14, correction_a5 block c4Zero d4a4 b4d4,
    correction_b4 block c4Zero d4a4,
    correction_c4 block c4Zero,
    correction_other_word block ⟨4, by decide⟩ (by decide)]
  exact d5_unchanged _ _ _ _ _ c4Zero a5b4

theorem correction_c5_high_bit (block : Vector Word 16)
    (c4Zero : c4Word block &&& mask21 = 0)
    (d4a4 :
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask21 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] &&& mask21)
    (b4d4 : b4Word block &&& mask21 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask21)
    (a5b4 : a5Word block &&& mask21 = b4Word block &&& mask21)
    (carryGuard : (c5Word block).getLsbD 30 = true) :
    (c5Word (table3Correction block)).getLsbD 31 =
      !(c5Word block).getLsbD 31 := by
  unfold c5Word
  rw [correction_c4 block c4Zero,
    correction_d5 block c4Zero d4a4 b4d4 a5b4,
    correction_a5 block c4Zero d4a4 b4d4,
    correction_b4 block c4Zero d4a4,
    correction_other_word block ⟨8, by decide⟩ (by decide)]
  exact c5_first_word_increment_flips_high _ _ _ _ _ carryGuard

def table3PreparedBlock (block : Vector Word 16) : Prop :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 14
  table3Prepared prior[3] (c4Word block) prior[1] prior[2]
    block[15] block[0] block[4] block[8]

theorem correction_trace (block : Vector Word 16)
    (prepared : table3PreparedBlock block) :
    (firstRoundPrefix Cryptopals.MD4.initial (table3Correction block) 16)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 16)[1] ∧
    (secondPrefix (table3Correction block) 1)[1] =
      (secondPrefix block 1)[1] ∧
    (secondPrefix (table3Correction block) 2)[1] =
      (secondPrefix block 2)[1] ∧
    (secondPrefix (table3Correction block) 3)[1].getLsbD 31 =
      !(secondPrefix block 3)[1].getLsbD 31 := by
  dsimp only [table3PreparedBlock, table3Prepared] at prepared
  rcases prepared with ⟨c4Zero, d4a4, b4d4, a5b4, carryGuard⟩
  refine ⟨?_, ?_, ?_, ?_⟩
  · simpa only [b4_trace] using correction_b4 block c4Zero d4a4
  · simpa only [a5_trace] using correction_a5 block c4Zero d4a4 b4d4
  · simpa only [d5_trace] using correction_d5 block c4Zero d4a4 b4d4 a5b4
  · simpa only [c5_trace] using
      correction_c5_high_bit block c4Zero d4a4 b4d4 a5b4 carryGuard

theorem correction_meets_c5_bit32 (block : Vector Word 16)
    (prepared : table3PreparedBlock block)
    (bad : (secondPrefix block 3)[1].getLsbD 31 ≠
      (secondPrefix block 2)[1].getLsbD 31) :
    (secondPrefix (table3Correction block) 3)[1].getLsbD 31 =
      (secondPrefix (table3Correction block) 2)[1].getLsbD 31 := by
  have trace := correction_trace block prepared
  rw [trace.2.2.2, trace.2.2.1]
  cases hc : (secondPrefix block 3)[1].getLsbD 31 <;>
    cases hd : (secondPrefix block 2)[1].getLsbD 31 <;> simp_all

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_prepared_block : table3PreparedBlock preparedBlock := by
  unfold table3PreparedBlock table3Prepared
  decide +kernel

end Cryptopals.MD4C5Bit32Correction55
