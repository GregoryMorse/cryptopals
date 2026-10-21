import MD4B5BitCorrection55

set_option autoImplicit false
set_option maxRecDepth 4096

namespace Cryptopals.MD4B5M10Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4StateShift55
open Cryptopals.MD4B5BitCorrection55
open Cryptopals.MD4C6Bit32Correction55

abbrev Word := BitVec 32

/-- A reusable full-trace conclusion for the m10/m12/m14 route. Once the
    first-round state rejoins and the first three second-round words agree,
    the isolated decrement in m12 flips b5 bit 31. -/
theorem b5_high_bit_of_rejoined_first_round
    (before after : Vector Word 16)
    (sameFirst : firstRoundPrefix Cryptopals.MD4.initial before 16 =
      firstRoundPrefix Cryptopals.MD4.initial after 16)
    (sameWords : ∀ step, step < 3 →
      inputWord before 1 step = inputWord after 1 step)
    (m12Delta : after[12] = before[12] - mask18) :
    (secondPrefix after 4)[1].getLsbD 31 =
      !(secondPrefix before 4)[1].getLsbD 31 := by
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
  exact forward_b5_bit31_flips _ _ _ _ _ false

private theorem rotateLeft_onehot_7_to_18 :
    (((1 : Word) <<< 7).rotateLeft 11) = mask18 := by
  decide +kernel

private theorem rotateLeft_bit_7_to_18 (value : Word) :
    (value.rotateLeft 11).getLsbD 18 = value.getLsbD 7 := by
  simp

/-- Paper bit 8 of m10 becomes bit 19 of c3. The zero output bit prevents
    a carry, so the full c3 word, not merely that bit, rises by 2^18. -/
theorem rotate11_increment_at7 (value : Word)
    (outputZero : value.rotateLeft 11 &&& mask18 = 0) :
    (value + ((1 : Word) <<< 7)).rotateLeft 11 =
      value.rotateLeft 11 + mask18 := by
  have inputBitZero : value.getLsbD 7 = false := by
    have h := BitVec.and_twoPow (value.rotateLeft 11) 18
    change value.rotateLeft 11 &&& BitVec.twoPow 32 18 = 0 at outputZero
    rw [outputZero] at h
    by_cases hb : value.getLsbD 7 = true
    · simp only [rotateLeft_bit_7_to_18, hb, ↓reduceIte] at h
      have nonzero : BitVec.twoPow 32 18 ≠ 0 := by decide
      exact (nonzero h.symm).elim
    · cases hbit : value.getLsbD 7 <;> simp_all
  have inputZero : value &&& ((1 : Word) <<< 7) = 0 := by
    change value &&& BitVec.twoPow 32 7 = 0
    have h := BitVec.and_twoPow value 7
    simp only [inputBitZero] at h
    exact h
  rw [add_disjoint_eq_xor value _ inputZero,
    rotateLeft_xor_11, rotateLeft_onehot_7_to_18]
  exact (add_disjoint_eq_xor (value.rotateLeft 11) mask18 outputZero).symm

theorem c3_increment_from_m10 (a b c d word : Word)
    (c3Zero : forwardFirst a b c d word 11 &&& mask18 = 0) :
    forwardFirst a b c d (word + ((1 : Word) <<< 7)) 11 =
      forwardFirst a b c d word 11 + mask18 := by
  unfold forwardFirst at *
  have h := rotate11_increment_at7 (a + choose b c d + word) c3Zero
  simpa only [BitVec.add_assoc] using h

/-- The changed c3 bit is a selector for b3. Equal d3/a3 branch bits
    make the b3 choice term and output completely unchanged. -/
theorem b3_shielded (b2 c3 d3 a3 m11 : Word)
    (c3Zero : c3 &&& mask18 = 0)
    (branchesEqual : d3 &&& mask18 = a3 &&& mask18) :
    forwardFirst b2 (c3 + mask18) d3 a3 m11 19 =
      forwardFirst b2 c3 d3 a3 m11 19 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor c3 mask18 c3Zero]
  rw [choose_selector_xor_guard c3 d3 a3 mask18 branchesEqual]

private theorem choose_second_xor_effect (b c d mask : Word) :
    choose b (c ^^^ mask) d =
      choose b c d ^^^ (b &&& mask) := by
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

/-- A set b3 selector and zero c3 branch bit make the a4 choice term
    increase by exactly 2^18. Decreasing m12 cancels it modulo 2^32. -/
theorem choose_second_increment (b c d : Word)
    (selected : b &&& mask18 = mask18)
    (secondZero : c &&& mask18 = 0) :
    choose b (c + mask18) d = choose b c d + mask18 := by
  rw [add_disjoint_eq_xor c mask18 secondZero,
    choose_second_xor_effect, selected]
  exact (add_disjoint_eq_xor (choose b c d) mask18
    (choose_zero_when_selected_second_zero b c d mask18
      selected secondZero)).symm

theorem a4_preserved (a3 b3 c3 d3 m12 : Word)
    (b3Set : b3 &&& mask18 = mask18)
    (c3Zero : c3 &&& mask18 = 0) :
    forwardFirst a3 b3 (c3 + mask18) d3 (m12 - mask18) 3 =
      forwardFirst a3 b3 c3 d3 m12 3 := by
  unfold forwardFirst
  rw [choose_second_increment b3 c3 d3 b3Set c3Zero]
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

/-- The set a4 selector shields the c3 change from the d4 step. -/
theorem d4_preserved (d3 a4 b3 c3 m13 : Word)
    (a4Set : a4 &&& mask18 = mask18)
    (c3Zero : c3 &&& mask18 = 0) :
    forwardFirst d3 a4 b3 (c3 + mask18) m13 7 =
      forwardFirst d3 a4 b3 c3 m13 7 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor c3 mask18 c3Zero]
  rw [choose_third_shielded a4 b3 c3 mask18 a4Set]

/-- At c4, the changed prior c3 state is canceled directly by m14. -/
theorem c4_preserved (c3 d4 a4 b3 m14 : Word) :
    forwardFirst (c3 + mask18) d4 a4 b3 (m14 - mask18) 11 =
      forwardFirst c3 d4 a4 b3 m14 11 := by
  unfold forwardFirst
  apply congrArg (fun value : Word => value.rotateLeft 11)
  abel

def localC3 (c2 d3 a3 b2 m10 : Word) : Word :=
  forwardFirst c2 d3 a3 b2 m10 11

def localB3 (c2 d3 a3 b2 m10 m11 : Word) : Word :=
  forwardFirst b2 (localC3 c2 d3 a3 b2 m10) d3 a3 m11 19

def localA4 (c2 d3 a3 b2 m10 m11 m12 : Word) : Word :=
  forwardFirst a3 (localB3 c2 d3 a3 b2 m10 m11)
    (localC3 c2 d3 a3 b2 m10) d3 m12 3

def localD4 (c2 d3 a3 b2 m10 m11 m12 m13 : Word) : Word :=
  forwardFirst d3 (localA4 c2 d3 a3 b2 m10 m11 m12)
    (localB3 c2 d3 a3 b2 m10 m11)
    (localC3 c2 d3 a3 b2 m10) m13 7

def localC4 (c2 d3 a3 b2 m10 m11 m12 m13 m14 : Word) : Word :=
  forwardFirst (localC3 c2 d3 a3 b2 m10)
    (localD4 c2 d3 a3 b2 m10 m11 m12 m13)
    (localA4 c2 d3 a3 b2 m10 m11 m12)
    (localB3 c2 d3 a3 b2 m10 m11) m14 11

def localB4 (c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 : Word) : Word :=
  forwardFirst (localB3 c2 d3 a3 b2 m10 m11)
    (localC4 c2 d3 a3 b2 m10 m11 m12 m13 m14)
    (localD4 c2 d3 a3 b2 m10 m11 m12 m13)
    (localA4 c2 d3 a3 b2 m10 m11 m12) m15 19

def localTail (c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 : Word) :
    Cryptopals.MD4.State :=
  ⟨#[localA4 c2 d3 a3 b2 m10 m11 m12,
     localB4 c2 d3 a3 b2 m10 m11 m12 m13 m14 m15,
     localC4 c2 d3 a3 b2 m10 m11 m12 m13 m14,
     localD4 c2 d3 a3 b2 m10 m11 m12 m13], by rfl⟩

/-- The four paper selector guards suffice to rejoin the entire first-round
    register after m15 for arbitrary input words, including arbitrary carries
    outside the isolated correction bit. -/
theorem guarded_local_tail_rejoins
    (c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 : Word)
    (c3Zero : localC3 c2 d3 a3 b2 m10 &&& mask18 = 0)
    (branchesEqual : d3 &&& mask18 = a3 &&& mask18)
    (b3Set : localB3 c2 d3 a3 b2 m10 m11 &&& mask18 = mask18)
    (a4Set : localA4 c2 d3 a3 b2 m10 m11 m12 &&& mask18 = mask18) :
    localTail c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) m11
      (m12 - mask18) m13 (m14 - mask18) m15 =
    localTail c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 := by
  have hC3 : localC3 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) =
      localC3 c2 d3 a3 b2 m10 + mask18 := by
    exact c3_increment_from_m10 c2 d3 a3 b2 m10 c3Zero
  have hB3 : localB3 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) m11 =
      localB3 c2 d3 a3 b2 m10 m11 := by
    unfold localB3
    rw [hC3]
    exact b3_shielded b2 (localC3 c2 d3 a3 b2 m10) d3 a3 m11
      c3Zero branchesEqual
  have hA4 : localA4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) m11
      (m12 - mask18) = localA4 c2 d3 a3 b2 m10 m11 m12 := by
    unfold localA4
    rw [hB3, hC3]
    exact a4_preserved a3 (localB3 c2 d3 a3 b2 m10 m11)
      (localC3 c2 d3 a3 b2 m10) d3 m12 b3Set c3Zero
  have hD4 : localD4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) m11
      (m12 - mask18) m13 = localD4 c2 d3 a3 b2 m10 m11 m12 m13 := by
    unfold localD4
    rw [hA4, hB3, hC3]
    exact d4_preserved d3 (localA4 c2 d3 a3 b2 m10 m11 m12)
      (localB3 c2 d3 a3 b2 m10 m11)
      (localC3 c2 d3 a3 b2 m10) m13 a4Set c3Zero
  have hC4 : localC4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) m11
      (m12 - mask18) m13 (m14 - mask18) =
      localC4 c2 d3 a3 b2 m10 m11 m12 m13 m14 := by
    unfold localC4
    rw [hC3, hD4, hA4, hB3]
    exact c4_preserved (localC3 c2 d3 a3 b2 m10)
      (localD4 c2 d3 a3 b2 m10 m11 m12 m13)
      (localA4 c2 d3 a3 b2 m10 m11 m12)
      (localB3 c2 d3 a3 b2 m10 m11) m14
  have hB4 : localB4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) m11
      (m12 - mask18) m13 (m14 - mask18) m15 =
      localB4 c2 d3 a3 b2 m10 m11 m12 m13 m14 m15 := by
    unfold localB4
    rw [hB3, hC4, hD4, hA4]
  apply Vector.ext
  intro index within
  have cases : index = 0 ∨ index = 1 ∨ index = 2 ∨ index = 3 := by omega
  rcases cases with h | h | h | h <;> subst index
  · change localA4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) m11
        (m12 - mask18) = localA4 c2 d3 a3 b2 m10 m11 m12
    exact hA4
  · change localB4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) m11
        (m12 - mask18) m13 (m14 - mask18) m15 =
        localB4 c2 d3 a3 b2 m10 m11 m12 m13 m14 m15
    exact hB4
  · change localC4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) m11
        (m12 - mask18) m13 (m14 - mask18) =
        localC4 c2 d3 a3 b2 m10 m11 m12 m13 m14
    exact hC4
  · change localD4 c2 d3 a3 b2 (m10 + ((1 : Word) <<< 7)) m11
        (m12 - mask18) m13 = localD4 c2 d3 a3 b2 m10 m11 m12 m13
    exact hD4

private theorem first_round_step_as_shift (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Nat) :
    Cryptopals.MD4.roundStep state 0 step block =
      shiftState state (forwardFirst state[0] state[1] state[2] state[3]
        (inputWord block 0 step) (Cryptopals.MD4.shift 0 step)) := by
  rw [round_step_is_shift, first_round_step_output]

private theorem first_round_segment (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start count : Nat) :
    firstRoundPrefix state block (start + count) =
      (List.range count).foldl (fun current offset =>
        Cryptopals.MD4.roundStep current 0 (start + offset) block)
        (firstRoundPrefix state block start) := by
  induction count with
  | zero => simp
  | succ count ih =>
    rw [Nat.add_succ, firstRoundPrefix, ih, List.range_succ]
    simp [List.foldl_append]

/-- The six local equations above are exactly MD4 round-one steps m10..m15. -/
theorem local_tail_is_first_round_suffix (block : Vector Word 16) :
    let prior := firstRoundPrefix Cryptopals.MD4.initial block 10
    firstRoundPrefix Cryptopals.MD4.initial block 16 =
      localTail prior[0] prior[1] prior[2] prior[3]
        block[10] block[11] block[12] block[13] block[14] block[15] := by
  dsimp only
  generalize hprior : firstRoundPrefix Cryptopals.MD4.initial block 10 = prior
  change firstRoundPrefix Cryptopals.MD4.initial block (10 + 6) = _
  rw [first_round_segment Cryptopals.MD4.initial block 10 6]
  rw [hprior]
  rw [show List.range 6 = [0, 1, 2, 3, 4, 5] by decide]
  simp only [List.foldl_cons, List.foldl_nil, Nat.reduceAdd]
  simp only [first_round_step_as_shift]
  simp only [show inputWord block 0 10 = block[10] from first_round_read block 10 (by decide),
    show inputWord block 0 11 = block[11] from first_round_read block 11 (by decide),
    show inputWord block 0 12 = block[12] from first_round_read block 12 (by decide),
    show inputWord block 0 13 = block[13] from first_round_read block 13 (by decide),
    show inputWord block 0 14 = block[14] from first_round_read block 14 (by decide),
    show inputWord block 0 15 = block[15] from first_round_read block 15 (by decide)]
  simp only [show Cryptopals.MD4.shift 0 10 = 11 by decide,
    show Cryptopals.MD4.shift 0 11 = 19 by decide,
    show Cryptopals.MD4.shift 0 12 = 3 by decide,
    show Cryptopals.MD4.shift 0 13 = 7 by decide,
    show Cryptopals.MD4.shift 0 14 = 11 by decide,
    show Cryptopals.MD4.shift 0 15 = 19 by decide]
  rfl

/-- The production route edits only m10, m12 and m14. -/
def m10Correction (block : Vector Word 16) : Vector Word 16 :=
  let changed10 := rewriteWord block ⟨0, by decide⟩ ⟨10, by decide⟩
    (block[10] + ((1 : Word) <<< 7))
  let changed12 := rewriteWord changed10 ⟨0, by decide⟩ ⟨12, by decide⟩
    (block[12] - mask18)
  rewriteWord changed12 ⟨0, by decide⟩ ⟨14, by decide⟩
    (block[14] - mask18)

theorem m10_correction_word (block : Vector Word 16) (index : Fin 16) :
    (m10Correction block)[index.val] =
      if index.val = 10 then block[10] + ((1 : Word) <<< 7)
      else if index.val = 12 then block[12] - mask18
      else if index.val = 14 then block[14] - mask18
      else block[index.val] := by
  fin_cases index <;> simp [m10Correction, rewriteWord, Cryptopals.MD4.wordIndex]

theorem m10_correction_preserves_prefix10 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (m10Correction block) 10 =
      firstRoundPrefix Cryptopals.MD4.initial block 10 := by
  unfold m10Correction
  rw [prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _ 10 (by decide)]
  rw [prefix_rewrite_preserves_before _ _ ⟨12, by decide⟩ _ 10 (by decide)]
  exact prefix_rewrite_preserves_before _ _ ⟨10, by decide⟩ _ 10 (by decide)

def m10Guards (block : Vector Word 16) : Prop :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 10
  let c2 := prior[0]
  let d3 := prior[1]
  let a3 := prior[2]
  let b2 := prior[3]
  localC3 c2 d3 a3 b2 block[10] &&& mask18 = 0 ∧
    d3 &&& mask18 = a3 &&& mask18 ∧
    localB3 c2 d3 a3 b2 block[10] block[11] &&& mask18 = mask18 ∧
    localA4 c2 d3 a3 b2 block[10] block[11] block[12] &&& mask18 = mask18

/-- The actual three-word m10 modifier rejoins the complete first-round
    state for every 16-word block satisfying the four paper guards. -/
theorem m10_correction_rejoins_first_round (block : Vector Word 16)
    (guards : m10Guards block) :
    firstRoundPrefix Cryptopals.MD4.initial (m10Correction block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold m10Guards at guards
  obtain ⟨c3Zero, branchesEqual, b3Set, a4Set⟩ := guards
  rw [local_tail_is_first_round_suffix (m10Correction block),
    local_tail_is_first_round_suffix block,
    m10_correction_preserves_prefix10]
  have w10 : (m10Correction block)[10] =
      block[10] + ((1 : Word) <<< 7) := by
    simpa using m10_correction_word block ⟨10, by decide⟩
  have w11 : (m10Correction block)[11] = block[11] := by
    simpa using m10_correction_word block ⟨11, by decide⟩
  have w12 : (m10Correction block)[12] = block[12] - mask18 := by
    simpa using m10_correction_word block ⟨12, by decide⟩
  have w13 : (m10Correction block)[13] = block[13] := by
    simpa using m10_correction_word block ⟨13, by decide⟩
  have w14 : (m10Correction block)[14] = block[14] - mask18 := by
    simpa using m10_correction_word block ⟨14, by decide⟩
  have w15 : (m10Correction block)[15] = block[15] := by
    simpa using m10_correction_word block ⟨15, by decide⟩
  rw [w10, w11, w12, w13, w14, w15]
  exact guarded_local_tail_rejoins _ _ _ _ _ _ _ _ _ _
    c3Zero branchesEqual b3Set a4Set

theorem m10_correction_preserves_first_three_second_words
    (block : Vector Word 16) :
    ∀ step, step < 3 →
      inputWord block 1 step = inputWord (m10Correction block) 1 step := by
  intro step bound
  cases step with
  | zero =>
    simpa [inputWord, Cryptopals.MD4.wordIndex] using
      (m10_correction_word block ⟨0, by decide⟩).symm
  | succ step =>
    cases step with
    | zero =>
      simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (m10_correction_word block ⟨4, by decide⟩).symm
    | succ step =>
      cases step with
      | zero =>
        simpa [inputWord, Cryptopals.MD4.wordIndex] using
          (m10_correction_word block ⟨8, by decide⟩).symm
      | succ _ => omega

/-- For any block meeting the four paper guards, the real m10/m12/m14
    correction preserves a5, d5 and c5 and flips zero-based b5 bit 31. -/
theorem m10_correction_flips_b5_high_bit (block : Vector Word 16)
    (guards : m10Guards block) :
    (secondPrefix (m10Correction block) 4)[1].getLsbD 31 =
      !(secondPrefix block 4)[1].getLsbD 31 := by
  have m12Delta : (m10Correction block)[12] = block[12] - mask18 := by
    simpa using m10_correction_word block ⟨12, by decide⟩
  exact b5_high_bit_of_rejoined_first_round block (m10Correction block)
    (m10_correction_rejoins_first_round block guards).symm
    (m10_correction_preserves_first_three_second_words block)
    m12Delta

/-- Reverse the generator's three-word b5 high-bit correction on its
    collision fixture. The public theorem below certifies the forward route. -/
def preparedWords : List Word :=
  [0x244f9d37,0x6e4dfc60,0x37b88fcb,0xa08fbe5e,
   0x9776632d,0x9e4a3caa,0xc873a2c8,0xc4b6925f,
   0x0a12cac8,0x4be6d8d9,0x052b6d1b,0x11a163ec,
   0xe260a961,0x2e6424af,0x308afc02,0x806a171c]

def preparedBlock : Vector Word 16 :=
  Vector.ofFn fun index => preparedWords.getD index.val 0

def correctedBlock : Vector Word 16 :=
  Cryptopals.MD4Path55.generatedBlock

theorem corrected_is_generated :
    correctedBlock[10] = preparedBlock[10] + 0x80 ∧
      correctedBlock[12] = preparedBlock[12] - mask18 ∧
      correctedBlock[14] = preparedBlock[14] - mask18 ∧
      (∀ index : Fin 16, index.val ≠ 10 → index.val ≠ 12 →
        index.val ≠ 14 → correctedBlock[index] = preparedBlock[index]) := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_c3_bit18_zero :
    Cryptopals.MD4Path55.stepWord preparedBlock 10 &&& mask18 = 0 := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_d3_a3_bit18_equal :
    (Cryptopals.MD4Path55.stepWord preparedBlock 9 ^^^
      Cryptopals.MD4Path55.stepWord preparedBlock 8) &&& mask18 = 0 := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_b3_bit18_set :
    Cryptopals.MD4Path55.stepWord preparedBlock 11 &&& mask18 = mask18 := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_a4_bit18_set :
    Cryptopals.MD4Path55.stepWord preparedBlock 12 &&& mask18 = mask18 := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_guards : m10Guards preparedBlock := by
  unfold m10Guards
  decide +kernel

theorem prepared_same_first_three_words :
    ∀ step, step < 3 →
      inputWord preparedBlock 1 step = inputWord correctedBlock 1 step := by
  intro step bound
  cases step with
  | zero => decide
  | succ step =>
    cases step with
    | zero => decide
    | succ step =>
      cases step with
      | zero => decide
      | succ _ => omega

theorem prepared_m12_delta :
    correctedBlock[12] = preparedBlock[12] - mask18 := by
  decide

theorem prepared_modification_eq_corrected :
    m10Correction preparedBlock = correctedBlock := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_a4_output_rejoins :
    Cryptopals.MD4Path55.stepWord preparedBlock 12 =
      Cryptopals.MD4Path55.stepWord correctedBlock 12 := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_d4_output_rejoins :
    Cryptopals.MD4Path55.stepWord preparedBlock 13 =
      Cryptopals.MD4Path55.stepWord correctedBlock 13 := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_c4_output_rejoins :
    Cryptopals.MD4Path55.stepWord preparedBlock 14 =
      Cryptopals.MD4Path55.stepWord correctedBlock 14 := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem prepared_b4_output_rejoins :
    Cryptopals.MD4Path55.stepWord preparedBlock 15 =
      Cryptopals.MD4Path55.stepWord correctedBlock 15 := by
  decide +kernel

private theorem first_round_fold_eq (block : Vector Word 16)
    (steps : List Nat) (state : Cryptopals.MD4.State)
    (within : ∀ step ∈ steps, step < 16) :
    steps.foldl (fun current step =>
      Cryptopals.MD4.roundStep current (step / 16) (step % 16) block) state =
    steps.foldl (fun current step =>
      Cryptopals.MD4.roundStep current 0 step block) state := by
  induction steps generalizing state with
  | nil => rfl
  | cons step rest ih =>
    have bound := within step (by simp)
    have remain : ∀ item ∈ rest, item < 16 := by
      intro item member
      exact within item (by simp [member])
    simp only [List.foldl_cons]
    have div : step / 16 = 0 := Nat.div_eq_of_lt bound
    have mod : step % 16 = step := Nat.mod_eq_of_lt bound
    rw [div, mod]
    exact ih _ remain

private theorem path_step_is_first_round (block : Vector Word 16)
    (step : Nat) (within : step < 16) :
    Cryptopals.MD4Path55.stepWord block step =
      (firstRoundPrefix Cryptopals.MD4.initial block (step + 1))[1] := by
  have notInitial : step ≠ 48 := by omega
  unfold Cryptopals.MD4Path55.stepWord
  rw [ite_eq_right notInitial]
  rw [first_round_prefix_eq_foldl]
  apply congrArg (fun state : Cryptopals.MD4.State => state[1])
  apply first_round_fold_eq
  intro item member
  have bound : item < step + 1 := List.mem_range.mp member
  omega

theorem prepared_rejoins_first_round :
    firstRoundPrefix Cryptopals.MD4.initial preparedBlock 16 =
      firstRoundPrefix Cryptopals.MD4.initial correctedBlock 16 := by
  apply first_four_rejoin Cryptopals.MD4.initial preparedBlock correctedBlock 12
  · simpa only [path_step_is_first_round _ 12 (by decide), Nat.reduceAdd] using
      prepared_a4_output_rejoins
  · simpa only [path_step_is_first_round _ 13 (by decide), Nat.reduceAdd] using
      prepared_d4_output_rejoins
  · simpa only [path_step_is_first_round _ 14 (by decide), Nat.reduceAdd] using
      prepared_c4_output_rejoins
  · simpa only [path_step_is_first_round _ 15 (by decide), Nat.reduceAdd] using
      prepared_b4_output_rejoins

theorem generated_m10_route_flips_b5_high_bit :
    (secondPrefix correctedBlock 4)[1].getLsbD 31 =
      !(secondPrefix preparedBlock 4)[1].getLsbD 31 := by
  rw [← prepared_modification_eq_corrected]
  exact m10_correction_flips_b5_high_bit preparedBlock prepared_guards

end Cryptopals.MD4B5M10Correction55
