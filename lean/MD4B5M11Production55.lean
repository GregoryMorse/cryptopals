import MD4B5M10Correction55

set_option autoImplicit false
set_option maxRecDepth 4096

namespace Cryptopals.MD4B5M11Production55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4StateShift55
open Cryptopals.MD4B5BitCorrection55
open Cryptopals.MD4B5M10Correction55
open Cryptopals.MD4C6Bit32Correction55

abbrev Word := BitVec 32

private theorem rotateLeft_xor_19 (left right : Word) :
    (left ^^^ right).rotateLeft 19 =
      left.rotateLeft 19 ^^^ right.rotateLeft 19 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 19 <;> simp [low, within]

private theorem rotateLeft_onehot_29_to_16 :
    (((1 : Word) <<< 29).rotateLeft 19) = mask16 := by
  decide +kernel

private theorem rotateLeft_bit_29_to_16 (value : Word) :
    (value.rotateLeft 19).getLsbD 16 = value.getLsbD 29 := by
  simp

/-- Incrementing paper bit 30 of m11 toggles b3's zero-based bit 16 with
    no carry when that b3 output bit was originally zero. -/
theorem rotate19_increment_at29 (value : Word)
    (outputZero : value.rotateLeft 19 &&& mask16 = 0) :
    (value + ((1 : Word) <<< 29)).rotateLeft 19 =
      value.rotateLeft 19 + mask16 := by
  have inputBitZero : value.getLsbD 29 = false := by
    have h := BitVec.and_twoPow (value.rotateLeft 19) 16
    change value.rotateLeft 19 &&& BitVec.twoPow 32 16 = 0 at outputZero
    rw [outputZero] at h
    by_cases hb : value.getLsbD 29 = true
    · simp only [rotateLeft_bit_29_to_16, hb, ↓reduceIte] at h
      have nonzero : BitVec.twoPow 32 16 ≠ 0 := by decide
      exact (nonzero h.symm).elim
    · cases hbit : value.getLsbD 29 <;> simp_all
  have inputZero : value &&& ((1 : Word) <<< 29) = 0 := by
    change value &&& BitVec.twoPow 32 29 = 0
    have h := BitVec.and_twoPow value 29
    simp only [inputBitZero] at h
    exact h
  rw [add_disjoint_eq_xor value _ inputZero,
    rotateLeft_xor_19, rotateLeft_onehot_29_to_16]
  exact (add_disjoint_eq_xor (value.rotateLeft 19) mask16 outputZero).symm

theorem b3_increment_from_m11 (b2 c3 d3 a3 m11 : Word)
    (b3Zero : forwardFirst b2 c3 d3 a3 m11 19 &&& mask16 = 0) :
    forwardFirst b2 c3 d3 a3 (m11 + ((1 : Word) <<< 29)) 19 =
      forwardFirst b2 c3 d3 a3 m11 19 + mask16 := by
  unfold forwardFirst at *
  have h := rotate19_increment_at29 (b2 + choose c3 d3 a3 + m11) b3Zero
  simpa only [BitVec.add_assoc] using h

private theorem c3_d3_difference_at16 (c3 d3 : Word)
    (c3Set : c3 &&& mask16 = mask16)
    (d3Zero : d3 &&& mask16 = 0) :
    mask16 &&& (c3 ^^^ d3) = mask16 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hc := congrArg (fun word : Word => word.getLsbD index) c3Set
  have hd := congrArg (fun word : Word => word.getLsbD index) d3Zero
  simp only [BitVec.getLsbD_and] at hc hd
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_xor]
  cases hci : c3.getLsbD index <;> cases hdi : d3.getLsbD index <;>
    cases hm : mask16.getLsbD index <;> simp_all

private theorem old_a4_choice_zero (b3 c3 d3 : Word)
    (b3Zero : b3 &&& mask16 = 0)
    (d3Zero : d3 &&& mask16 = 0) :
    choose b3 c3 d3 &&& mask16 = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hb := congrArg (fun word : Word => word.getLsbD index) b3Zero
  have hd := congrArg (fun word : Word => word.getLsbD index) d3Zero
  simp only [BitVec.getLsbD_and] at hb hd
  simp only [choose, BitVec.getLsbD_and, BitVec.getLsbD_or,
    BitVec.getLsbD_not]
  cases hbi : b3.getLsbD index <;> cases hci : c3.getLsbD index <;>
    cases hdi : d3.getLsbD index <;> cases hm : mask16.getLsbD index <;>
      simp_all

theorem a4_choice_increment (b3 c3 d3 : Word)
    (b3Zero : b3 &&& mask16 = 0)
    (c3Set : c3 &&& mask16 = mask16)
    (d3Zero : d3 &&& mask16 = 0) :
    choose (b3 + mask16) c3 d3 = choose b3 c3 d3 + mask16 := by
  rw [add_disjoint_eq_xor b3 mask16 b3Zero]
  exact choose_mask_add b3 c3 d3 mask16
    (c3_d3_difference_at16 c3 d3 c3Set d3Zero)
    (old_a4_choice_zero b3 c3 d3 b3Zero d3Zero)

theorem a4_preserved (a3 b3 c3 d3 m12 : Word)
    (b3Zero : b3 &&& mask16 = 0)
    (c3Set : c3 &&& mask16 = mask16)
    (d3Zero : d3 &&& mask16 = 0) :
    forwardFirst a3 (b3 + mask16) c3 d3 (m12 - mask16) 3 =
      forwardFirst a3 b3 c3 d3 m12 3 := by
  unfold forwardFirst
  rw [a4_choice_increment b3 c3 d3 b3Zero c3Set d3Zero]
  apply congrArg (fun value : Word => value.rotateLeft 3)
  abel

private theorem choose_second_shielded (b c d mask : Word)
    (selectorZero : b &&& mask = 0) :
    choose b (c ^^^ mask) d = choose b c d := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hb := congrArg (fun word : Word => word.getLsbD index) selectorZero
  simp only [BitVec.getLsbD_and] at hb
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not, BitVec.getLsbD_xor]
  cases hbi : b.getLsbD index <;> cases hci : c.getLsbD index <;>
    cases hdi : d.getLsbD index <;> cases hm : mask.getLsbD index <;>
      simp_all

theorem d4_preserved (d3 a4 b3 c3 m13 : Word)
    (a4Zero : a4 &&& mask16 = 0)
    (b3Zero : b3 &&& mask16 = 0) :
    forwardFirst d3 a4 (b3 + mask16) c3 m13 7 =
      forwardFirst d3 a4 b3 c3 m13 7 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor b3 mask16 b3Zero]
  rw [choose_second_shielded a4 b3 c3 mask16 a4Zero]

private theorem choose_third_shielded (b c d mask : Word)
    (selectorSet : b &&& mask = mask) :
    choose b c (d ^^^ mask) = choose b c d := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hb := congrArg (fun word : Word => word.getLsbD index) selectorSet
  simp only [BitVec.getLsbD_and] at hb
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not, BitVec.getLsbD_xor]
  cases hbi : b.getLsbD index <;> cases hci : c.getLsbD index <;>
    cases hdi : d.getLsbD index <;> cases hm : mask.getLsbD index <;>
      simp_all

theorem c4_preserved (c3 d4 a4 b3 m14 : Word)
    (d4Set : d4 &&& mask16 = mask16)
    (b3Zero : b3 &&& mask16 = 0) :
    forwardFirst c3 d4 a4 (b3 + mask16) m14 11 =
      forwardFirst c3 d4 a4 b3 m14 11 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor b3 mask16 b3Zero]
  rw [choose_third_shielded d4 a4 b3 mask16 d4Set]

theorem b4_preserved (b3 c4 d4 a4 m15 : Word) :
    forwardFirst (b3 + mask16) c4 d4 a4 (m15 - mask16) 19 =
      forwardFirst b3 c4 d4 a4 m15 19 := by
  unfold forwardFirst
  apply congrArg (fun value : Word => value.rotateLeft 19)
  abel

/-- The five necessary selector bits make the production m11/m12/m15
    correction rejoin all four MD4 registers after the first round. -/
theorem guarded_local_m11_tail_rejoins
    (c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 : Word)
    (b3Zero : localB3 c2 d3 a3 b2 m10 m11 &&& mask16 = 0)
    (c3Set : localC3 c2 d3 a3 b2 m10 &&& mask16 = mask16)
    (d3Zero : d3 &&& mask16 = 0)
    (a4Zero : localA4 c2 d3 a3 b2 m10 m11 m12 &&& mask16 = 0)
    (d4Set : localD4 c2 d3 a3 b2 m10 m11 m12 m13 &&& mask16 = mask16) :
    localTail c2 d3 a3 b2 m10 (m11 + ((1 : Word) <<< 29))
      (m12 - mask16) m13 m14 (m15 - mask16) =
    localTail c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 := by
  have hB3 : localB3 c2 d3 a3 b2 m10 (m11 + ((1 : Word) <<< 29)) =
      localB3 c2 d3 a3 b2 m10 m11 + mask16 := by
    exact b3_increment_from_m11 b2 (localC3 c2 d3 a3 b2 m10)
      d3 a3 m11 b3Zero
  have hA4 : localA4 c2 d3 a3 b2 m10 (m11 + ((1 : Word) <<< 29))
      (m12 - mask16) = localA4 c2 d3 a3 b2 m10 m11 m12 := by
    unfold localA4
    rw [hB3]
    exact a4_preserved a3 (localB3 c2 d3 a3 b2 m10 m11)
      (localC3 c2 d3 a3 b2 m10) d3 m12 b3Zero c3Set d3Zero
  have hD4 : localD4 c2 d3 a3 b2 m10 (m11 + ((1 : Word) <<< 29))
      (m12 - mask16) m13 = localD4 c2 d3 a3 b2 m10 m11 m12 m13 := by
    unfold localD4
    rw [hA4, hB3]
    exact d4_preserved d3 (localA4 c2 d3 a3 b2 m10 m11 m12)
      (localB3 c2 d3 a3 b2 m10 m11)
      (localC3 c2 d3 a3 b2 m10) m13 a4Zero b3Zero
  have hC4 : localC4 c2 d3 a3 b2 m10 (m11 + ((1 : Word) <<< 29))
      (m12 - mask16) m13 m14 = localC4 c2 d3 a3 b2 m10 m11 m12 m13 m14 := by
    unfold localC4
    rw [hD4, hA4, hB3]
    exact c4_preserved (localC3 c2 d3 a3 b2 m10)
      (localD4 c2 d3 a3 b2 m10 m11 m12 m13)
      (localA4 c2 d3 a3 b2 m10 m11 m12)
      (localB3 c2 d3 a3 b2 m10 m11) m14 d4Set b3Zero
  have hB4 : localB4 c2 d3 a3 b2 m10 (m11 + ((1 : Word) <<< 29))
      (m12 - mask16) m13 m14 (m15 - mask16) =
      localB4 c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 := by
    unfold localB4
    rw [hB3, hC4, hD4, hA4]
    exact b4_preserved (localB3 c2 d3 a3 b2 m10 m11)
      (localC4 c2 d3 a3 b2 m10 m11 m12 m13 m14)
      (localD4 c2 d3 a3 b2 m10 m11 m12 m13)
      (localA4 c2 d3 a3 b2 m10 m11 m12) m15
  apply Vector.ext
  intro index within
  have cases : index = 0 ∨ index = 1 ∨ index = 2 ∨ index = 3 := by omega
  rcases cases with h | h | h | h <;> subst index
  · change localA4 c2 d3 a3 b2 m10 (m11 + ((1 : Word) <<< 29))
        (m12 - mask16) = localA4 c2 d3 a3 b2 m10 m11 m12
    exact hA4
  · change localB4 c2 d3 a3 b2 m10 (m11 + ((1 : Word) <<< 29))
        (m12 - mask16) m13 m14 (m15 - mask16) =
        localB4 c2 d3 a3 b2 m10 m11 m12 m13 m14 m15
    exact hB4
  · change localC4 c2 d3 a3 b2 m10 (m11 + ((1 : Word) <<< 29))
        (m12 - mask16) m13 m14 = localC4 c2 d3 a3 b2 m10 m11 m12 m13 m14
    exact hC4
  · change localD4 c2 d3 a3 b2 m10 (m11 + ((1 : Word) <<< 29))
        (m12 - mask16) m13 = localD4 c2 d3 a3 b2 m10 m11 m12 m13
    exact hD4

def m11Correction (block : Vector Word 16) : Vector Word 16 :=
  let changed11 := rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩
    (block[11] + ((1 : Word) <<< 29))
  let changed12 := rewriteWord changed11 ⟨0, by decide⟩ ⟨12, by decide⟩
    (block[12] - mask16)
  rewriteWord changed12 ⟨0, by decide⟩ ⟨15, by decide⟩
    (block[15] - mask16)

theorem m11_correction_word (block : Vector Word 16) (index : Fin 16) :
    (m11Correction block)[index.val] =
      if index.val = 11 then block[11] + ((1 : Word) <<< 29)
      else if index.val = 12 then block[12] - mask16
      else if index.val = 15 then block[15] - mask16
      else block[index.val] := by
  fin_cases index <;> simp [m11Correction, rewriteWord, Cryptopals.MD4.wordIndex]

theorem m11_correction_preserves_prefix10 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (m11Correction block) 10 =
      firstRoundPrefix Cryptopals.MD4.initial block 10 := by
  unfold m11Correction
  rw [prefix_rewrite_preserves_before _ _ ⟨15, by decide⟩ _ 10 (by decide)]
  rw [prefix_rewrite_preserves_before _ _ ⟨12, by decide⟩ _ 10 (by decide)]
  exact prefix_rewrite_preserves_before _ _ ⟨11, by decide⟩ _ 10 (by decide)

def m11Guards (block : Vector Word 16) : Prop :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 10
  let c2 := prior[0]
  let d3 := prior[1]
  let a3 := prior[2]
  let b2 := prior[3]
  localB3 c2 d3 a3 b2 block[10] block[11] &&& mask16 = 0 ∧
    localC3 c2 d3 a3 b2 block[10] &&& mask16 = mask16 ∧
    d3 &&& mask16 = 0 ∧
    localA4 c2 d3 a3 b2 block[10] block[11] block[12] &&& mask16 = 0 ∧
    localD4 c2 d3 a3 b2 block[10] block[11] block[12] block[13] &&&
      mask16 = mask16

/-- The exact three-word production modifier rejoins round one on every
    block satisfying the five explicit selector guards. -/
theorem m11_correction_rejoins_first_round (block : Vector Word 16)
    (guards : m11Guards block) :
    firstRoundPrefix Cryptopals.MD4.initial (m11Correction block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold m11Guards at guards
  obtain ⟨b3Zero, c3Set, d3Zero, a4Zero, d4Set⟩ := guards
  rw [local_tail_is_first_round_suffix (m11Correction block),
    local_tail_is_first_round_suffix block,
    m11_correction_preserves_prefix10]
  have w10 : (m11Correction block)[10] = block[10] := by
    simpa using m11_correction_word block ⟨10, by decide⟩
  have w11 : (m11Correction block)[11] =
      block[11] + ((1 : Word) <<< 29) := by
    simpa using m11_correction_word block ⟨11, by decide⟩
  have w12 : (m11Correction block)[12] = block[12] - mask16 := by
    simpa using m11_correction_word block ⟨12, by decide⟩
  have w13 : (m11Correction block)[13] = block[13] := by
    simpa using m11_correction_word block ⟨13, by decide⟩
  have w14 : (m11Correction block)[14] = block[14] := by
    simpa using m11_correction_word block ⟨14, by decide⟩
  have w15 : (m11Correction block)[15] = block[15] - mask16 := by
    simpa using m11_correction_word block ⟨15, by decide⟩
  rw [w10, w11, w12, w13, w14, w15]
  exact guarded_local_m11_tail_rejoins _ _ _ _ _ _ _ _ _ _
    b3Zero c3Set d3Zero a4Zero d4Set

theorem b5_bit29_of_rejoined_first_round
    (before after : Vector Word 16)
    (sameFirst : firstRoundPrefix Cryptopals.MD4.initial before 16 =
      firstRoundPrefix Cryptopals.MD4.initial after 16)
    (sameWords : ∀ step, step < 3 →
      inputWord before 1 step = inputWord after 1 step)
    (m12Delta : after[12] = before[12] - mask16) :
    (secondPrefix after 4)[1].getLsbD 29 =
      !(secondPrefix before 4)[1].getLsbD 29 := by
  have shared := second_prefix_eq_of_same_first_and_words
    before after 3 sameFirst sameWords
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
  rw [afterB5, beforeB5, ← shared, m12Delta]
  exact forward_b5_bit29_flips _ _ _ _ _ false

theorem m11_correction_preserves_first_three_second_words
    (block : Vector Word 16) :
    ∀ step, step < 3 →
      inputWord block 1 step = inputWord (m11Correction block) 1 step := by
  intro step bound
  cases step with
  | zero =>
    simpa [inputWord, Cryptopals.MD4.wordIndex] using
      (m11_correction_word block ⟨0, by decide⟩).symm
  | succ step =>
    cases step with
    | zero =>
      simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (m11_correction_word block ⟨4, by decide⟩).symm
    | succ step =>
      cases step with
      | zero =>
        simpa [inputWord, Cryptopals.MD4.wordIndex] using
          (m11_correction_word block ⟨8, by decide⟩).symm
      | succ _ => omega

/-- The production m11/m12/m15 route flips b5 bit 29 for arbitrary guarded
    MD4 blocks; no random-bit or collision assumption is used. -/
theorem m11_correction_flips_b5_bit29 (block : Vector Word 16)
    (guards : m11Guards block) :
    (secondPrefix (m11Correction block) 4)[1].getLsbD 29 =
      !(secondPrefix block 4)[1].getLsbD 29 := by
  have m12Delta : (m11Correction block)[12] = block[12] - mask16 := by
    simpa using m11_correction_word block ⟨12, by decide⟩
  exact b5_bit29_of_rejoined_first_round block (m11Correction block)
    (m11_correction_rejoins_first_round block guards).symm
    (m11_correction_preserves_first_three_second_words block)
    m12Delta

def preparedWords : List Word :=
  [0x37852e64,0x73589e32,0x505c6804,0x8c4e060d,
   0x8190d336,0x66196339,0xac920372,0x04a60c53,
   0x5cf70810,0x82983b47,0xa77e5eaa,0xda0783df,
   0x1aef3724,0xacfe9946,0xd9bf3150,0xbf551c40]

def correctedWords : List Word :=
  [0x37852e64,0x73589e32,0x505c6804,0x8c4e060d,
   0x8190d336,0x66196339,0xac920372,0x04a60c53,
   0x5cf70810,0x82983b47,0xa77e5eaa,0xfa0783df,
   0x1aee3724,0xacfe9946,0xd9bf3150,0xbf541c40]

def preparedBlock : Vector Word 16 :=
  Vector.ofFn fun index => preparedWords.getD index.val 0

def correctedBlock : Vector Word 16 :=
  Vector.ofFn fun index => correctedWords.getD index.val 0

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_guards : m11Guards preparedBlock := by
  unfold m11Guards
  decide +kernel

theorem prepared_correction_exact_words :
    m11Correction preparedBlock = correctedBlock := by
  decide +kernel

theorem prepared_b5_bit29_flips :
    (secondPrefix correctedBlock 4)[1].getLsbD 29 =
      !(secondPrefix preparedBlock 4)[1].getLsbD 29 := by
  rw [← prepared_correction_exact_words]
  exact m11_correction_flips_b5_bit29 preparedBlock prepared_guards

end Cryptopals.MD4B5M11Production55
