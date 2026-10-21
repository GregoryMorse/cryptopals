import MD4C5Bit32Correction55

set_option autoImplicit false

namespace Cryptopals.MD4C5Bit29Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4C6Bit32Correction55
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4StateShift55
open Cryptopals.MD4C5Bit32Correction55

abbrev Word := BitVec 32

/-- Naito's m14 bit-8 increment becomes a bit-19 increment in c4. -/
def mask19 : Word := (1 : Word) <<< 19

private theorem rotateLeft_onehot_8_to_19 :
    (((1 : Word) <<< 8).rotateLeft 11) = mask19 := by
  decide +kernel

private theorem rotateLeft_bit_8_to_19 (value : Word) :
    (value.rotateLeft 11).getLsbD 19 = value.getLsbD 8 := by
  simp

theorem rotate11_increment_at8 (value : Word)
    (outputZero : value.rotateLeft 11 &&& mask19 = 0) :
    (value + ((1 : Word) <<< 8)).rotateLeft 11 =
      value.rotateLeft 11 + mask19 := by
  have inputBitZero : value.getLsbD 8 = false := by
    have h := BitVec.and_twoPow (value.rotateLeft 11) 19
    change value.rotateLeft 11 &&& BitVec.twoPow 32 19 = 0 at outputZero
    rw [outputZero] at h
    by_cases hb : value.getLsbD 8 = true
    · simp only [rotateLeft_bit_8_to_19, hb, ↓reduceIte] at h
      have nonzero : BitVec.twoPow 32 19 ≠ 0 := by decide
      exact (nonzero h.symm).elim
    · cases hbit : value.getLsbD 8 <;> simp_all
  have inputZero : value &&& ((1 : Word) <<< 8) = 0 := by
    change value &&& BitVec.twoPow 32 8 = 0
    have h := BitVec.and_twoPow value 8
    simp only [inputBitZero] at h
    exact h
  rw [add_disjoint_eq_xor value _ inputZero,
    rotateLeft_xor_11, rotateLeft_onehot_8_to_19]
  exact (add_disjoint_eq_xor (value.rotateLeft 11) mask19 outputZero).symm

theorem first_step_m14_increment (a b c d word : Word)
    (c4Zero : forwardFirst a b c d word 11 &&& mask19 = 0) :
    forwardFirst a b c d (word + ((1 : Word) <<< 8)) 11 =
      forwardFirst a b c d word 11 + mask19 := by
  unfold forwardFirst at *
  have h := rotate11_increment_at8 (a + choose b c d + word) c4Zero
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

theorem b4_unchanged (b3 c4 d4 a4 m15 : Word)
    (c4Zero : c4 &&& mask19 = 0)
    (branchesEqual : d4 &&& mask19 = a4 &&& mask19) :
    forwardFirst b3 (c4 + mask19) d4 a4 m15 19 =
      forwardFirst b3 c4 d4 a4 m15 19 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor c4 mask19 c4Zero]
  rw [choose_selector_xor_guard c4 d4 a4 mask19 branchesEqual]

theorem a5_unchanged (a4 b4 c4 d4 m0 : Word)
    (c4Zero : c4 &&& mask19 = 0)
    (branchesEqual : b4 &&& mask19 = d4 &&& mask19) :
    forwardSecond a4 b4 (c4 + mask19) d4 m0 3 =
      forwardSecond a4 b4 c4 d4 m0 3 := by
  unfold forwardSecond forwardWord
  rw [add_disjoint_eq_xor c4 mask19 c4Zero]
  rw [majority_second_xor_guard b4 c4 d4 mask19 branchesEqual]

theorem d5_unchanged (d4 a5 b4 c4 m4 : Word)
    (c4Zero : c4 &&& mask19 = 0)
    (branchesEqual : a5 &&& mask19 = b4 &&& mask19) :
    forwardSecond d4 a5 b4 (c4 + mask19) m4 5 =
      forwardSecond d4 a5 b4 c4 m4 5 := by
  unfold forwardSecond forwardWord
  rw [add_disjoint_eq_xor c4 mask19 c4Zero]
  rw [majority_third_xor_guard a5 b4 c4 mask19 branchesEqual]

private theorem no_carry_to_bit19 (value : Word) :
    BitVec.carry 19 value mask19 false = false := by
  have h : mask19.toNat % 2^19 = 0 := by decide
  have bound : value.toNat % 2^19 < 2^19 := Nat.mod_lt _ (by decide)
  simp only [BitVec.carry, Bool.toNat_false, Nat.add_zero, h]
  exact decide_eq_false (by omega)

/-- No carry enters bit 19, so the rotated c5 output bit 28 flips. -/
theorem add_mask19_flips_bit19 (value : Word) :
    (value + mask19).getLsbD 19 = !value.getLsbD 19 := by
  rw [BitVec.getLsbD_add (by decide)]
  have bit : mask19.getLsbD 19 = true := by decide
  rw [bit, no_carry_to_bit19]
  cases value.getLsbD 19 <;> rfl

theorem rotate9_bit28 (value : Word) :
    (value.rotateLeft 9).getLsbD 28 = value.getLsbD 19 := by
  simp

theorem c5_first_word_increment_flips_bit28
    (a b c d word : Word) :
    (forwardSecond (a + mask19) b c d word 9).getLsbD 28 =
      !(forwardSecond a b c d word 9).getLsbD 28 := by
  let preimage := a + majority b c d + word + 0x5a827999
  have shifted :
      (a + mask19) + majority b c d + word + 0x5a827999 =
        preimage + mask19 := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  simp only [forwardSecond, forwardWord, shifted, rotate9_bit28]
  exact add_mask19_flips_bit19 preimage

/-- The four selector guards needed by the exact production m14 branch. -/
def prepared (block : Vector Word 16) : Prop :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 14
  let c4 := c4Word block
  let b4 := b4Word block
  let a5 := a5Word block
  c4 &&& mask19 = 0 ∧
    prior[1] &&& mask19 = prior[2] &&& mask19 ∧
    b4 &&& mask19 = prior[1] &&& mask19 ∧
    a5 &&& mask19 = b4 &&& mask19

/-- Only m14 changes; the earlier first-round prefix is identical. -/
def correction (block : Vector Word 16) : Vector Word 16 :=
  rewriteWord block ⟨0, by decide⟩ ⟨14, by decide⟩
    (block[14] + ((1 : Word) <<< 8))

private theorem correction_prefix14 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block) 14 =
      firstRoundPrefix Cryptopals.MD4.initial block 14 := by
  exact prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _ 14 (by decide)

theorem correction_rejoins_prefix14 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block) 14 =
      firstRoundPrefix Cryptopals.MD4.initial block 14 :=
  correction_prefix14 block

private theorem correction_word14 (block : Vector Word 16) :
    (correction block)[14] = block[14] + ((1 : Word) <<< 8) := by
  simp [correction, rewriteWord, Cryptopals.MD4.wordIndex]

private theorem correction_other_word (block : Vector Word 16) (other : Fin 16)
    (different : other.val ≠ 14) :
    (correction block)[other.val] = block[other.val] := by
  exact rewrite_preserves_other_word _ _ _ _ other
    (by simpa [correction, Cryptopals.MD4.wordIndex] using different.symm)

private theorem correction_c4 (block : Vector Word 16)
    (c4Zero : c4Word block &&& mask19 = 0) :
    c4Word (correction block) = c4Word block + mask19 := by
  unfold c4Word at *
  rw [correction_prefix14, correction_word14]
  exact first_step_m14_increment _ _ _ _ _ c4Zero

theorem correction_c4_step (block : Vector Word 16)
    (guards : prepared block) :
    c4Word (correction block) = c4Word block + mask19 := by
  exact correction_c4 block guards.1

theorem correction_word8 (block : Vector Word 16) :
    (correction block)[8] = block[8] := by
  exact correction_other_word block ⟨8, by decide⟩ (by decide)

private theorem correction_b4 (block : Vector Word 16)
    (c4Zero : c4Word block &&& mask19 = 0)
    (d4a4 :
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask19 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] &&& mask19) :
    b4Word (correction block) = b4Word block := by
  unfold b4Word
  rw [correction_prefix14, correction_c4 block c4Zero,
    correction_other_word block ⟨15, by decide⟩ (by decide)]
  exact b4_unchanged _ _ _ _ _ c4Zero d4a4

private theorem correction_a5 (block : Vector Word 16)
    (c4Zero : c4Word block &&& mask19 = 0)
    (d4a4 :
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask19 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] &&& mask19)
    (b4d4 : b4Word block &&& mask19 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask19) :
    a5Word (correction block) = a5Word block := by
  unfold a5Word
  rw [correction_prefix14, correction_b4 block c4Zero d4a4,
    correction_c4 block c4Zero,
    correction_other_word block ⟨0, by decide⟩ (by decide)]
  exact a5_unchanged _ _ _ _ _ c4Zero b4d4

private theorem correction_d5 (block : Vector Word 16)
    (c4Zero : c4Word block &&& mask19 = 0)
    (d4a4 :
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask19 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] &&& mask19)
    (b4d4 : b4Word block &&& mask19 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask19)
    (a5b4 : a5Word block &&& mask19 = b4Word block &&& mask19) :
    d5Word (correction block) = d5Word block := by
  unfold d5Word
  rw [correction_prefix14, correction_a5 block c4Zero d4a4 b4d4,
    correction_b4 block c4Zero d4a4,
    correction_c4 block c4Zero,
    correction_other_word block ⟨4, by decide⟩ (by decide)]
  exact d5_unchanged _ _ _ _ _ c4Zero a5b4

private theorem correction_c5 (block : Vector Word 16)
    (c4Zero : c4Word block &&& mask19 = 0)
    (d4a4 :
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask19 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] &&& mask19)
    (b4d4 : b4Word block &&& mask19 =
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& mask19)
    (a5b4 : a5Word block &&& mask19 = b4Word block &&& mask19) :
    (c5Word (correction block)).getLsbD 28 =
      !(c5Word block).getLsbD 28 := by
  unfold c5Word
  rw [correction_c4 block c4Zero,
    correction_d5 block c4Zero d4a4 b4d4 a5b4,
    correction_a5 block c4Zero d4a4 b4d4,
    correction_b4 block c4Zero d4a4,
    correction_other_word block ⟨8, by decide⟩ (by decide)]
  exact c5_first_word_increment_flips_bit28 _ _ _ _ _

/-- For every guarded 64-byte block, the production edit preserves b4, a5,
    d5 and flips c5's zero-based bit 28. -/
theorem correction_trace (block : Vector Word 16)
    (guards : prepared block) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block) 16)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 16)[1] ∧
    (secondPrefix (correction block) 1)[1] = (secondPrefix block 1)[1] ∧
    (secondPrefix (correction block) 2)[1] = (secondPrefix block 2)[1] ∧
    (secondPrefix (correction block) 3)[1].getLsbD 28 =
      !(secondPrefix block 3)[1].getLsbD 28 := by
  dsimp only [prepared] at guards
  rcases guards with ⟨c4Zero, d4a4, b4d4, a5b4⟩
  refine ⟨?_, ?_, ?_, ?_⟩
  · simpa only [b4_trace] using correction_b4 block c4Zero d4a4
  · simpa only [a5_trace] using correction_a5 block c4Zero d4a4 b4d4
  · simpa only [d5_trace] using correction_d5 block c4Zero d4a4 b4d4 a5b4
  · simpa only [c5_trace] using
      correction_c5 block c4Zero d4a4 b4d4 a5b4

theorem correction_meets_c5_bit29 (block : Vector Word 16)
    (guards : prepared block)
    (bad : (secondPrefix block 3)[1].getLsbD 28 ≠
      (secondPrefix block 2)[1].getLsbD 28) :
    (secondPrefix (correction block) 3)[1].getLsbD 28 =
      (secondPrefix (correction block) 2)[1].getLsbD 28 := by
  have trace := correction_trace block guards
  rw [trace.2.2.2, trace.2.2.1]
  cases hc : (secondPrefix block 3)[1].getLsbD 28 <;>
    cases hd : (secondPrefix block 2)[1].getLsbD 28 <;> simp_all

/-- Reverse the generated collision's exact m14 bit-8 update. -/
def preparedBlock : Vector Word 16 :=
  rewriteWord generatedBlock ⟨0, by decide⟩ ⟨14, by decide⟩
    (generatedBlock[14] - ((1 : Word) <<< 8))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_fixture_guards : prepared preparedBlock := by
  unfold prepared
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_fixture_round_trip :
    correction preparedBlock = generatedBlock := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_fixture_bad_bit :
    (secondPrefix preparedBlock 3)[1].getLsbD 28 ≠
      (secondPrefix preparedBlock 2)[1].getLsbD 28 := by
  decide +kernel

theorem prepared_fixture_corrected :
    (secondPrefix (correction preparedBlock) 3)[1].getLsbD 28 =
      (secondPrefix (correction preparedBlock) 2)[1].getLsbD 28 :=
  correction_meets_c5_bit29 preparedBlock
    prepared_fixture_guards prepared_fixture_bad_bit

end Cryptopals.MD4C5Bit29Correction55
