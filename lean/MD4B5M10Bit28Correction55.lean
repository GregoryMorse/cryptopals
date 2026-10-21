import MD4B5M10Correction55

set_option autoImplicit false
set_option maxRecDepth 4096

namespace Cryptopals.MD4B5M10Bit28Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4StateShift55
open Cryptopals.MD4B5BitCorrection55
open Cryptopals.MD4B5M10Correction55
open Cryptopals.MD4C6Bit32Correction55

abbrev Word := BitVec 32

def mask15 : Word := (1 : Word) <<< 15

private theorem rotateLeft_onehot_4_to_15 :
    (((1 : Word) <<< 4).rotateLeft 11) = mask15 := by
  decide +kernel

private theorem rotateLeft_bit_4_to_15 (value : Word) :
    (value.rotateLeft 11).getLsbD 15 = value.getLsbD 4 := by
  simp

theorem rotate11_increment_at4 (value : Word)
    (outputZero : value.rotateLeft 11 &&& mask15 = 0) :
    (value + ((1 : Word) <<< 4)).rotateLeft 11 =
      value.rotateLeft 11 + mask15 := by
  have inputBitZero : value.getLsbD 4 = false := by
    have h := BitVec.and_twoPow (value.rotateLeft 11) 15
    change value.rotateLeft 11 &&& BitVec.twoPow 32 15 = 0 at outputZero
    rw [outputZero] at h
    by_cases hb : value.getLsbD 4 = true
    · simp only [rotateLeft_bit_4_to_15, hb, ↓reduceIte] at h
      have nonzero : BitVec.twoPow 32 15 ≠ 0 := by decide
      exact (nonzero h.symm).elim
    · cases hbit : value.getLsbD 4 <;> simp_all
  have inputZero : value &&& ((1 : Word) <<< 4) = 0 := by
    change value &&& BitVec.twoPow 32 4 = 0
    have h := BitVec.and_twoPow value 4
    simp only [inputBitZero] at h
    exact h
  rw [add_disjoint_eq_xor value _ inputZero,
    rotateLeft_xor_11, rotateLeft_onehot_4_to_15]
  exact (add_disjoint_eq_xor (value.rotateLeft 11) mask15 outputZero).symm

theorem c3_increment_from_m10_bit28 (a b c d word : Word)
    (c3Zero : forwardFirst a b c d word 11 &&& mask15 = 0) :
    forwardFirst a b c d (word + ((1 : Word) <<< 4)) 11 =
      forwardFirst a b c d word 11 + mask15 := by
  unfold forwardFirst at *
  have h := rotate11_increment_at4 (a + choose b c d + word) c3Zero
  simpa only [BitVec.add_assoc] using h

theorem b3_shielded_bit28 (b2 c3 d3 a3 m11 : Word)
    (c3Zero : c3 &&& mask15 = 0)
    (branchesEqual : d3 &&& mask15 = a3 &&& mask15) :
    forwardFirst b2 (c3 + mask15) d3 a3 m11 19 =
      forwardFirst b2 c3 d3 a3 m11 19 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor c3 mask15 c3Zero]
  rw [choose_selector_xor_guard c3 d3 a3 mask15 branchesEqual]

private theorem choose_second_xor_effect (b c d mask : Word) :
    choose b (c ^^^ mask) d = choose b c d ^^^ (b &&& mask) := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_xor, BitVec.getLsbD_not,
    show decide (index < 32) = true by simp [within], Bool.true_and]
  cases b.getLsbD index <;> cases c.getLsbD index <;>
    cases d.getLsbD index <;> cases mask.getLsbD index <;> rfl

private theorem choose_zero_when_selected_second_zero
    (b c d mask : Word)
    (selected : b &&& mask = mask)
    (secondZero : c &&& mask = 0) :
    choose b c d &&& mask = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hs := congrArg (fun word : Word => word.getLsbD index) selected
  have hz := congrArg (fun word : Word => word.getLsbD index) secondZero
  simp only [BitVec.getLsbD_and] at hs hz
  simp only [choose, BitVec.getLsbD_and, BitVec.getLsbD_or,
    BitVec.getLsbD_not]
  cases hb : b.getLsbD index <;> cases hc : c.getLsbD index <;>
    cases hd : d.getLsbD index <;> cases hm : mask.getLsbD index <;> simp_all

theorem choose_second_increment_bit28 (b c d : Word)
    (selected : b &&& mask15 = mask15)
    (secondZero : c &&& mask15 = 0) :
    choose b (c + mask15) d = choose b c d + mask15 := by
  rw [add_disjoint_eq_xor c mask15 secondZero,
    choose_second_xor_effect, selected]
  exact (add_disjoint_eq_xor (choose b c d) mask15
    (choose_zero_when_selected_second_zero b c d mask15
      selected secondZero)).symm

theorem a4_preserved_bit28 (a3 b3 c3 d3 m12 : Word)
    (b3Set : b3 &&& mask15 = mask15)
    (c3Zero : c3 &&& mask15 = 0) :
    forwardFirst a3 b3 (c3 + mask15) d3 (m12 - mask15) 3 =
      forwardFirst a3 b3 c3 d3 m12 3 := by
  unfold forwardFirst
  rw [choose_second_increment_bit28 b3 c3 d3 b3Set c3Zero]
  apply congrArg (fun value : Word => value.rotateLeft 3)
  abel

private theorem choose_third_shielded (b c d mask : Word)
    (selected : b &&& mask = mask) :
    choose b c (d ^^^ mask) = choose b c d := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hs := congrArg (fun word : Word => word.getLsbD index) selected
  simp only [BitVec.getLsbD_and] at hs
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not, BitVec.getLsbD_xor]
  cases hb : b.getLsbD index <;> cases hc : c.getLsbD index <;>
    cases hd : d.getLsbD index <;> cases hm : mask.getLsbD index <;> simp_all

theorem d4_preserved_bit28 (d3 a4 b3 c3 m13 : Word)
    (a4Set : a4 &&& mask15 = mask15)
    (c3Zero : c3 &&& mask15 = 0) :
    forwardFirst d3 a4 b3 (c3 + mask15) m13 7 =
      forwardFirst d3 a4 b3 c3 m13 7 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor c3 mask15 c3Zero]
  rw [choose_third_shielded a4 b3 c3 mask15 a4Set]

theorem c4_preserved_bit28 (c3 d4 a4 b3 m14 : Word) :
    forwardFirst (c3 + mask15) d4 a4 b3 (m14 - mask15) 11 =
      forwardFirst c3 d4 a4 b3 m14 11 := by
  unfold forwardFirst
  apply congrArg (fun value : Word => value.rotateLeft 11)
  abel

theorem guarded_local_tail_rejoins_bit28
    (c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 : Word)
    (c3Zero : localC3 c2 d3 a3 b2 m10 &&& mask15 = 0)
    (branchesEqual : d3 &&& mask15 = a3 &&& mask15)
    (b3Set : localB3 c2 d3 a3 b2 m10 m11 &&& mask15 = mask15)
    (a4Set : localA4 c2 d3 a3 b2 m10 m11 m12 &&& mask15 = mask15) :
    localTail c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) m11
      (m12 - mask15) m13 (m14 - mask15) m15 =
    localTail c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 := by
  have hC3 : localC3 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) =
      localC3 c2 d3 a3 b2 m10 + mask15 := by
    exact c3_increment_from_m10_bit28 c2 d3 a3 b2 m10 c3Zero
  have hB3 : localB3 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) m11 =
      localB3 c2 d3 a3 b2 m10 m11 := by
    unfold localB3
    rw [hC3]
    exact b3_shielded_bit28 b2 (localC3 c2 d3 a3 b2 m10) d3 a3 m11
      c3Zero branchesEqual
  have hA4 : localA4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) m11
      (m12 - mask15) = localA4 c2 d3 a3 b2 m10 m11 m12 := by
    unfold localA4
    rw [hB3, hC3]
    exact a4_preserved_bit28 a3 (localB3 c2 d3 a3 b2 m10 m11)
      (localC3 c2 d3 a3 b2 m10) d3 m12 b3Set c3Zero
  have hD4 : localD4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) m11
      (m12 - mask15) m13 = localD4 c2 d3 a3 b2 m10 m11 m12 m13 := by
    unfold localD4
    rw [hA4, hB3, hC3]
    exact d4_preserved_bit28 d3 (localA4 c2 d3 a3 b2 m10 m11 m12)
      (localB3 c2 d3 a3 b2 m10 m11)
      (localC3 c2 d3 a3 b2 m10) m13 a4Set c3Zero
  have hC4 : localC4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) m11
      (m12 - mask15) m13 (m14 - mask15) =
      localC4 c2 d3 a3 b2 m10 m11 m12 m13 m14 := by
    unfold localC4
    rw [hC3, hD4, hA4, hB3]
    exact c4_preserved_bit28 (localC3 c2 d3 a3 b2 m10)
      (localD4 c2 d3 a3 b2 m10 m11 m12 m13)
      (localA4 c2 d3 a3 b2 m10 m11 m12)
      (localB3 c2 d3 a3 b2 m10 m11) m14
  have hB4 : localB4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) m11
      (m12 - mask15) m13 (m14 - mask15) m15 =
      localB4 c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 := by
    unfold localB4
    rw [hB3, hC4, hD4, hA4]
  apply Vector.ext
  intro index within
  have cases : index = 0 ∨ index = 1 ∨ index = 2 ∨ index = 3 := by omega
  rcases cases with h | h | h | h <;> subst index
  · change localA4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) m11
        (m12 - mask15) = localA4 c2 d3 a3 b2 m10 m11 m12
    exact hA4
  · change localB4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) m11
        (m12 - mask15) m13 (m14 - mask15) m15 =
        localB4 c2 d3 a3 b2 m10 m11 m12 m13 m14 m15
    exact hB4
  · change localC4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) m11
        (m12 - mask15) m13 (m14 - mask15) =
        localC4 c2 d3 a3 b2 m10 m11 m12 m13 m14
    exact hC4
  · change localD4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 4)) m11
        (m12 - mask15) m13 = localD4 c2 d3 a3 b2 m10 m11 m12 m13
    exact hD4

def m10Correction28 (block : Vector Word 16) : Vector Word 16 :=
  let changed10 := rewriteWord block ⟨0, by decide⟩ ⟨10, by decide⟩
    (block[10] + ((1 : Word) <<< 4))
  let changed12 := rewriteWord changed10 ⟨0, by decide⟩ ⟨12, by decide⟩
    (block[12] - mask15)
  rewriteWord changed12 ⟨0, by decide⟩ ⟨14, by decide⟩
    (block[14] - mask15)

theorem m10_correction28_word (block : Vector Word 16) (index : Fin 16) :
    (m10Correction28 block)[index.val] =
      if index.val = 10 then block[10] + ((1 : Word) <<< 4)
      else if index.val = 12 then block[12] - mask15
      else if index.val = 14 then block[14] - mask15
      else block[index.val] := by
  fin_cases index <;> simp [m10Correction28, rewriteWord, Cryptopals.MD4.wordIndex]

theorem m10_correction28_preserves_prefix10 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (m10Correction28 block) 10 =
      firstRoundPrefix Cryptopals.MD4.initial block 10 := by
  unfold m10Correction28
  rw [prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _ 10 (by decide)]
  rw [prefix_rewrite_preserves_before _ _ ⟨12, by decide⟩ _ 10 (by decide)]
  exact prefix_rewrite_preserves_before _ _ ⟨10, by decide⟩ _ 10 (by decide)

def m10Guards28 (block : Vector Word 16) : Prop :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 10
  let c2 := prior[0]
  let d3 := prior[1]
  let a3 := prior[2]
  let b2 := prior[3]
  localC3 c2 d3 a3 b2 block[10] &&& mask15 = 0 ∧
    d3 &&& mask15 = a3 &&& mask15 ∧
    localB3 c2 d3 a3 b2 block[10] block[11] &&& mask15 = mask15 ∧
    localA4 c2 d3 a3 b2 block[10] block[11] block[12] &&& mask15 = mask15

theorem m10_correction28_rejoins_first_round (block : Vector Word 16)
    (guards : m10Guards28 block) :
    firstRoundPrefix Cryptopals.MD4.initial (m10Correction28 block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold m10Guards28 at guards
  obtain ⟨c3Zero, branchesEqual, b3Set, a4Set⟩ := guards
  rw [local_tail_is_first_round_suffix (m10Correction28 block),
    local_tail_is_first_round_suffix block,
    m10_correction28_preserves_prefix10]
  have w10 : (m10Correction28 block)[10] =
      block[10] + ((1 : Word) <<< 4) := by
    simpa using m10_correction28_word block ⟨10, by decide⟩
  have w11 : (m10Correction28 block)[11] = block[11] := by
    simpa using m10_correction28_word block ⟨11, by decide⟩
  have w12 : (m10Correction28 block)[12] = block[12] - mask15 := by
    simpa using m10_correction28_word block ⟨12, by decide⟩
  have w13 : (m10Correction28 block)[13] = block[13] := by
    simpa using m10_correction28_word block ⟨13, by decide⟩
  have w14 : (m10Correction28 block)[14] = block[14] - mask15 := by
    simpa using m10_correction28_word block ⟨14, by decide⟩
  have w15 : (m10Correction28 block)[15] = block[15] := by
    simpa using m10_correction28_word block ⟨15, by decide⟩
  rw [w10, w11, w12, w13, w14, w15]
  exact guarded_local_tail_rejoins_bit28 _ _ _ _ _ _ _ _ _ _
    c3Zero branchesEqual b3Set a4Set

theorem rotate13_bit28 (value : Word) :
    (value.rotateLeft 13).getLsbD 28 = value.getLsbD 15 := by
  simp

theorem forward_b5_bit28_flips (a b c d word : Word) :
    (forwardSecond a b c d (word - mask15) 13).getLsbD 28 =
      !(forwardSecond a b c d word 13).getLsbD 28 := by
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedSub :
      a + majority b c d + (word - mask15) + 0x5a827999 =
        preimage - mask15 := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  change ((a + majority b c d + (word - mask15) + 0x5a827999).rotateLeft 13).getLsbD 28 =
    !((a + majority b c d + word + 0x5a827999).rotateLeft 13).getLsbD 28
  rw [shiftedSub, rotate13_bit28, rotate13_bit28]
  exact sub_isolated_bit_flips preimage mask15 15
    (by decide) (by decide) (by decide)

theorem b5_bit28_of_rejoined_first_round
    (before after : Vector Word 16)
    (sameFirst : firstRoundPrefix Cryptopals.MD4.initial before 16 =
      firstRoundPrefix Cryptopals.MD4.initial after 16)
    (sameWords : ∀ step, step < 3 →
      inputWord before 1 step = inputWord after 1 step)
    (m12Delta : after[12] = before[12] - mask15) :
    (secondPrefix after 4)[1].getLsbD 28 =
      !(secondPrefix before 4)[1].getLsbD 28 := by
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
  exact forward_b5_bit28_flips _ _ _ _ _

theorem m10_correction28_preserves_first_three_second_words
    (block : Vector Word 16) :
    ∀ step, step < 3 →
      inputWord block 1 step = inputWord (m10Correction28 block) 1 step := by
  intro step bound
  cases step with
  | zero =>
    simpa [inputWord, Cryptopals.MD4.wordIndex] using
      (m10_correction28_word block ⟨0, by decide⟩).symm
  | succ step =>
    cases step with
    | zero =>
      simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (m10_correction28_word block ⟨4, by decide⟩).symm
    | succ step =>
      cases step with
      | zero =>
        simpa [inputWord, Cryptopals.MD4.wordIndex] using
          (m10_correction28_word block ⟨8, by decide⟩).symm
      | succ _ => omega

/-- For every block with the four paper guards, the production bit-28 edit
    rejoins round one, preserves a5/d5/c5, and flips b5 bit 28. -/
theorem m10_correction28_flips_b5_bit28 (block : Vector Word 16)
    (guards : m10Guards28 block) :
    (secondPrefix (m10Correction28 block) 4)[1].getLsbD 28 =
      !(secondPrefix block 4)[1].getLsbD 28 := by
  have m12Delta : (m10Correction28 block)[12] = block[12] - mask15 := by
    simpa using m10_correction28_word block ⟨12, by decide⟩
  exact b5_bit28_of_rejoined_first_round block (m10Correction28 block)
    (m10_correction28_rejoins_first_round block guards).symm
    (m10_correction28_preserves_first_three_second_words block)
    m12Delta

def preparedWords : List Word :=
  [0xef15ded4,0x89ff7085,0xc3c59b93,0x07308dc8,
   0x15dd349e,0x292f5d67,0x4084ea3f,0x1c9a2828,
   0x8634306b,0x57d94a34,0xf2152443,0x7044fd74,
   0xcb9a7b72,0x4cff1fe1,0x1cb80d5a,0xb77c43ca]

def correctedWords : List Word :=
  [0xef15ded4,0x89ff7085,0xc3c59b93,0x07308dc8,
   0x15dd349e,0x292f5d67,0x4084ea3f,0x1c9a2828,
   0x8634306b,0x57d94a34,0xf2152453,0x7044fd74,
   0xcb99fb72,0x4cff1fe1,0x1cb78d5a,0xb77c43ca]

def preparedBlock : Vector Word 16 :=
  Vector.ofFn fun index => preparedWords.getD index.val 0

def correctedBlock : Vector Word 16 :=
  Vector.ofFn fun index => correctedWords.getD index.val 0

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_guards : m10Guards28 preparedBlock := by
  unfold m10Guards28
  decide +kernel

theorem prepared_correction_exact_words :
    m10Correction28 preparedBlock = correctedBlock := by
  decide +kernel

theorem prepared_b5_bit28_flips :
    (secondPrefix correctedBlock 4)[1].getLsbD 28 =
      !(secondPrefix preparedBlock 4)[1].getLsbD 28 := by
  rw [← prepared_correction_exact_words]
  exact m10_correction28_flips_b5_bit28 preparedBlock prepared_guards

end Cryptopals.MD4B5M10Bit28Correction55
