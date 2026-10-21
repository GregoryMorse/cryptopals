import MD4C5M8Correction55
import MD4C6Bit32Correction55

set_option autoImplicit false

namespace Cryptopals.MD4C5M5Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4StateShift55
open Cryptopals.MD4C6Bit32Correction55
open Cryptopals.MD4B5BitCorrection55

abbrev Word := BitVec 32

/-- Input bit 9 or 10 of m5 becomes output bit 16 or 17 of d2. -/
def inputMask (bit : BitVec 5) : Word := (1 : Word) <<< bit.toNat
def stateMask (bit : BitVec 5) : Word := (1 : Word) <<< (bit + 7).toNat

private theorem choose_second_xor_guard (b c d mask : Word)
    (zero : b &&& mask = 0) :
    choose b (c ^^^ mask) d = choose b c d := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hz := congrArg (fun word : Word => word.getLsbD i) zero
  simp only [BitVec.getLsbD_and] at hz
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not, BitVec.getLsbD_xor]
  cases hb : b.getLsbD i <;> cases hc : c.getLsbD i <;>
    cases hd : d.getLsbD i <;> cases hm : mask.getLsbD i <;> simp_all

private theorem choose_third_xor_guard (b c d mask : Word)
    (zero : b &&& mask = 0) :
    choose b c (d ^^^ mask) = choose b c d ^^^ mask := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hz := congrArg (fun word : Word => word.getLsbD i) zero
  simp only [BitVec.getLsbD_and] at hz
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not, BitVec.getLsbD_xor]
  cases hb : b.getLsbD i <;> cases hc : c.getLsbD i <;>
    cases hd : d.getLsbD i <;> cases hm : mask.getLsbD i <;> simp_all

private theorem choose_disjoint (b c d mask : Word)
    (selectorZero : b &&& mask = 0) (thirdZero : d &&& mask = 0) :
    choose b c d &&& mask = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hb := congrArg (fun word : Word => word.getLsbD i) selectorZero
  have hd := congrArg (fun word : Word => word.getLsbD i) thirdZero
  simp only [BitVec.getLsbD_and] at hb hd
  simp only [choose, BitVec.getLsbD_and, BitVec.getLsbD_or,
    BitVec.getLsbD_not]
  cases hbi : b.getLsbD i <;> cases hc : c.getLsbD i <;>
    cases hdi : d.getLsbD i <;> cases hm : mask.getLsbD i <;> simp_all

/-- With d2's selected output bit clear, adding the production one-hot
    delta to m5 changes exactly that d2 bit and no other first-step bit. -/
theorem first_step_m5_increment (d1 a2 b1 c1 m5 : Word)
    (bit : BitVec 5)
    (zero : forwardFirst d1 a2 b1 c1 m5 7 &&& stateMask bit = 0) :
    forwardFirst d1 a2 b1 c1 (m5 + inputMask bit) 7 =
      forwardFirst d1 a2 b1 c1 m5 7 + stateMask bit := by
  let before : Cryptopals.MD4.State :=
    ⟨#[d1, a2, b1, c1], by rfl⟩
  let output := forwardFirst d1 a2 b1 c1 m5 7
  have outputBitZero : output.getLsbD (bit + 7).toNat = false := by
    have h := BitVec.and_twoPow output (bit + 7).toNat
    change output &&& BitVec.twoPow 32 (bit + 7).toNat = 0 at zero
    rw [zero] at h
    by_cases hb : output.getLsbD (bit + 7).toNat = true
    · simp only [hb, ↓reduceIte] at h
      have nonzero : BitVec.twoPow 32 (bit + 7).toNat ≠ 0 := by
        intro hn
        have hnat := congrArg BitVec.toNat hn
        rw [BitVec.toNat_twoPow_of_lt (bit + 7).isLt] at hnat
        norm_num at hnat
      exact (nonzero h.symm).elim
    · cases hbit : output.getLsbD (bit + 7).toNat <;> simp_all
  have signed : Cryptopals.MD4A6Correction55.signedFirstWord before m5 bit =
      m5 + inputMask bit := by
    change (if output.getLsbD (bit + 7).toNat then
      m5 - inputMask bit else m5 + inputMask bit) = _
    rw [outputBitZero]
    rfl
  have toggle := Cryptopals.MD4A6Correction55.signed_first_toggles_one_bit
    before m5 bit
  rw [signed] at toggle
  have asXor : output + stateMask bit = output ^^^ stateMask bit :=
    add_disjoint_eq_xor output (stateMask bit) zero
  rw [asXor]
  simpa [before, output, stateMask] using toggle

theorem c2_unchanged (c1 d2 a2 b1 m6 mask : Word)
    (d2Zero : d2 &&& mask = 0)
    (branchesEqual : a2 &&& mask = b1 &&& mask) :
    forwardFirst c1 (d2 + mask) a2 b1 m6 11 =
      forwardFirst c1 d2 a2 b1 m6 11 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor d2 mask d2Zero]
  rw [choose_selector_xor_guard d2 a2 b1 mask branchesEqual]

theorem b2_unchanged (b1 c2 d2 a2 m7 mask : Word)
    (d2Zero : d2 &&& mask = 0)
    (c2Zero : c2 &&& mask = 0) :
    forwardFirst b1 c2 (d2 + mask) a2 m7 19 =
      forwardFirst b1 c2 d2 a2 m7 19 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor d2 mask d2Zero]
  rw [choose_second_xor_guard c2 d2 a2 mask c2Zero]

theorem a3_unchanged (a2 b2 c2 d2 m8 mask : Word)
    (d2Zero : d2 &&& mask = 0)
    (b2Zero : b2 &&& mask = 0) :
    forwardFirst a2 b2 c2 (d2 + mask) (m8 - mask) 3 =
      forwardFirst a2 b2 c2 d2 m8 3 := by
  unfold forwardFirst
  rw [add_disjoint_eq_xor d2 mask d2Zero]
  rw [choose_third_xor_guard b2 c2 d2 mask b2Zero]
  rw [← add_disjoint_eq_xor (choose b2 c2 d2) mask
    (choose_disjoint b2 c2 d2 mask b2Zero d2Zero)]
  simp [BitVec.sub_eq_add_neg, add_assoc, add_comm, add_left_comm]

theorem d3_unchanged (d2 a3 b2 c2 m9 mask : Word) :
    forwardFirst (d2 + mask) a3 b2 c2 (m9 - mask) 7 =
      forwardFirst d2 a3 b2 c2 m9 7 := by
  simp [forwardFirst, BitVec.sub_eq_add_neg, add_assoc,
    add_comm, add_left_comm]

def localTailState (d1 a2 b1 c1 m5 m6 m7 m8 m9 : Word) :
    Cryptopals.MD4.State :=
  let d2 := forwardFirst d1 a2 b1 c1 m5 7
  let c2 := forwardFirst c1 d2 a2 b1 m6 11
  let b2 := forwardFirst b1 c2 d2 a2 m7 19
  let a3 := forwardFirst a2 b2 c2 d2 m8 3
  let d3 := forwardFirst d2 a3 b2 c2 m9 7
  ⟨#[c2, d3, a3, b2], by rfl⟩

/-- Under the four production guards, the m5/m8/m9 edits restore the
    complete first-round register state immediately after m9. -/
theorem local_tail_rejoins (d1 a2 b1 c1 m5 m6 m7 m8 m9 : Word)
    (bit : BitVec 5)
    (d2Zero : forwardFirst d1 a2 b1 c1 m5 7 &&& stateMask bit = 0)
    (branchesEqual : a2 &&& stateMask bit = b1 &&& stateMask bit)
    (c2Zero : forwardFirst c1
      (forwardFirst d1 a2 b1 c1 m5 7) a2 b1 m6 11 &&&
        stateMask bit = 0)
    (b2Zero : forwardFirst b1
      (forwardFirst c1 (forwardFirst d1 a2 b1 c1 m5 7) a2 b1 m6 11)
      (forwardFirst d1 a2 b1 c1 m5 7) a2 m7 19 &&&
        stateMask bit = 0) :
    localTailState d1 a2 b1 c1 (m5 + inputMask bit) m6 m7
      (m8 - stateMask bit) (m9 - stateMask bit) =
    localTailState d1 a2 b1 c1 m5 m6 m7 m8 m9 := by
  let mask := stateMask bit
  let d2 := forwardFirst d1 a2 b1 c1 m5 7
  let c2 := forwardFirst c1 d2 a2 b1 m6 11
  let b2 := forwardFirst b1 c2 d2 a2 m7 19
  let a3 := forwardFirst a2 b2 c2 d2 m8 3
  let d3 := forwardFirst d2 a3 b2 c2 m9 7
  let d2' := forwardFirst d1 a2 b1 c1 (m5 + inputMask bit) 7
  let c2' := forwardFirst c1 d2' a2 b1 m6 11
  let b2' := forwardFirst b1 c2' d2' a2 m7 19
  let a3' := forwardFirst a2 b2' c2' d2' (m8 - mask) 3
  let d3' := forwardFirst d2' a3' b2' c2' (m9 - mask) 7
  have hd2 : d2' = d2 + mask :=
    first_step_m5_increment d1 a2 b1 c1 m5 bit d2Zero
  have hc2 : c2' = c2 := by
    change forwardFirst c1 d2' a2 b1 m6 11 = c2
    rw [hd2]
    exact c2_unchanged c1 d2 a2 b1 m6 mask d2Zero branchesEqual
  have hb2 : b2' = b2 := by
    change forwardFirst b1 c2' d2' a2 m7 19 = b2
    rw [hc2, hd2]
    exact b2_unchanged b1 c2 d2 a2 m7 mask d2Zero c2Zero
  have ha3 : a3' = a3 := by
    change forwardFirst a2 b2' c2' d2' (m8 - mask) 3 = a3
    rw [hb2, hc2, hd2]
    exact a3_unchanged a2 b2 c2 d2 m8 mask d2Zero b2Zero
  have hd3 : d3' = d3 := by
    change forwardFirst d2' a3' b2' c2' (m9 - mask) 7 = d3
    rw [ha3, hb2, hc2, hd2]
    exact d3_unchanged d2 a3 b2 c2 m9 mask
  change (⟨#[c2', d3', a3', b2'], by rfl⟩ : Cryptopals.MD4.State) =
    ⟨#[c2, d3, a3, b2], by rfl⟩
  rw [hc2, hd3, ha3, hb2]

private def fiveFrom (state : Cryptopals.MD4.State)
    (block : Vector Word 16) : Cryptopals.MD4.State :=
  let s6 := Cryptopals.MD4.roundStep state 0 5 block
  let s7 := Cryptopals.MD4.roundStep s6 0 6 block
  let s8 := Cryptopals.MD4.roundStep s7 0 7 block
  let s9 := Cryptopals.MD4.roundStep s8 0 8 block
  Cryptopals.MD4.roundStep s9 0 9 block

private theorem prefix_as_five (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial block 10 =
      fiveFrom (firstRoundPrefix Cryptopals.MD4.initial block 5) block := by
  rfl

private theorem round_step_local (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Fin 16) :
    Cryptopals.MD4.roundStep state 0 step.val block =
      shiftState state (forwardFirst state[0] state[1] state[2] state[3]
        block[step.val] (Cryptopals.MD4.shift 0 step.val)) := by
  rw [round_step_is_shift]
  congr 1
  rw [first_round_step_output]
  rw [first_round_read block step.val step.isLt]

private theorem five_as_local (state : Cryptopals.MD4.State)
    (block : Vector Word 16) :
    fiveFrom state block =
      localTailState state[0] state[1] state[2] state[3]
        block[5] block[6] block[7] block[8] block[9] := by
  have h5 (s : Cryptopals.MD4.State) :
      Cryptopals.MD4.roundStep s 0 5 block =
        shiftState s (forwardFirst s[0] s[1] s[2] s[3] block[5] 7) := by
    simpa only [show Cryptopals.MD4.shift 0 5 = 7 by decide]
      using round_step_local s block ⟨5, by decide⟩
  have h6 (s : Cryptopals.MD4.State) :
      Cryptopals.MD4.roundStep s 0 6 block =
        shiftState s (forwardFirst s[0] s[1] s[2] s[3] block[6] 11) := by
    simpa only [show Cryptopals.MD4.shift 0 6 = 11 by decide]
      using round_step_local s block ⟨6, by decide⟩
  have h7 (s : Cryptopals.MD4.State) :
      Cryptopals.MD4.roundStep s 0 7 block =
        shiftState s (forwardFirst s[0] s[1] s[2] s[3] block[7] 19) := by
    simpa only [show Cryptopals.MD4.shift 0 7 = 19 by decide]
      using round_step_local s block ⟨7, by decide⟩
  have h8 (s : Cryptopals.MD4.State) :
      Cryptopals.MD4.roundStep s 0 8 block =
        shiftState s (forwardFirst s[0] s[1] s[2] s[3] block[8] 3) := by
    simpa only [show Cryptopals.MD4.shift 0 8 = 3 by decide]
      using round_step_local s block ⟨8, by decide⟩
  have h9 (s : Cryptopals.MD4.State) :
      Cryptopals.MD4.roundStep s 0 9 block =
        shiftState s (forwardFirst s[0] s[1] s[2] s[3] block[9] 7) := by
    simpa only [show Cryptopals.MD4.shift 0 9 = 7 by decide]
      using round_step_local s block ⟨9, by decide⟩
  simp only [fiveFrom, h5, h6, h7, h8, h9]
  rfl

theorem prefix10_as_local_tail (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial block 10 =
      localTailState
        (firstRoundPrefix Cryptopals.MD4.initial block 5)[0]
        (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
        (firstRoundPrefix Cryptopals.MD4.initial block 5)[2]
        (firstRoundPrefix Cryptopals.MD4.initial block 5)[3]
        block[5] block[6] block[7] block[8] block[9] := by
  rw [prefix_as_five]
  exact five_as_local _ block

/-- The four checks performed before the production m5 edit. -/
def prepared (state : Cryptopals.MD4.State)
    (m5 m6 m7 : Word) (bit : BitVec 5) : Prop :=
  let d2 := forwardFirst state[0] state[1] state[2] state[3] m5 7
  let c2 := forwardFirst state[3] d2 state[1] state[2] m6 11
  let b2 := forwardFirst state[2] c2 d2 state[1] m7 19
  d2 &&& stateMask bit = 0 ∧
    state[1] &&& stateMask bit = state[2] &&& stateMask bit ∧
    c2 &&& stateMask bit = 0 ∧
    b2 &&& stateMask bit = 0

theorem guarded_prefix10_rejoins (left right : Vector Word 16)
    (bit : BitVec 5)
    (samePrior : firstRoundPrefix Cryptopals.MD4.initial left 5 =
      firstRoundPrefix Cryptopals.MD4.initial right 5)
    (word5 : right[5] = left[5] + inputMask bit)
    (word6 : right[6] = left[6])
    (word7 : right[7] = left[7])
    (word8 : right[8] = left[8] - stateMask bit)
    (word9 : right[9] = left[9] - stateMask bit)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial left 5)
      left[5] left[6] left[7] bit) :
    firstRoundPrefix Cryptopals.MD4.initial right 10 =
      firstRoundPrefix Cryptopals.MD4.initial left 10 := by
  rcases guards with ⟨d2Zero, branchesEqual, c2Zero, b2Zero⟩
  rw [prefix10_as_local_tail right, prefix10_as_local_tail left]
  rw [← samePrior, word5, word6, word7, word8, word9]
  exact local_tail_rejoins _ _ _ _ _ _ _ _ _ bit
    d2Zero branchesEqual c2Zero b2Zero

theorem guarded_first_round_rejoins (left right : Vector Word 16)
    (bit : BitVec 5)
    (samePrior : firstRoundPrefix Cryptopals.MD4.initial left 5 =
      firstRoundPrefix Cryptopals.MD4.initial right 5)
    (word5 : right[5] = left[5] + inputMask bit)
    (word6 : right[6] = left[6])
    (word7 : right[7] = left[7])
    (word8 : right[8] = left[8] - stateMask bit)
    (word9 : right[9] = left[9] - stateMask bit)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial left 5)
      left[5] left[6] left[7] bit)
    (laterWords : ∀ step : Fin 16, 10 ≤ step.val →
      right[step.val] = left[step.val]) :
    firstRoundPrefix Cryptopals.MD4.initial right 16 =
      firstRoundPrefix Cryptopals.MD4.initial left 16 := by
  have joined := guarded_prefix10_rejoins left right bit samePrior
    word5 word6 word7 word8 word9 guards
  simpa using first_round_rejoin_continues_from
    Cryptopals.MD4.initial right left 10 6 (by omega) joined laterWords

def changed5 (block : Vector Word 16) (bit : BitVec 5) :
    Vector Word 16 :=
  rewriteWord block ⟨0, by decide⟩ ⟨5, by decide⟩
    (block[5] + inputMask bit)

def changed8 (block : Vector Word 16) (bit : BitVec 5) :
    Vector Word 16 :=
  rewriteWord (changed5 block bit) ⟨0, by decide⟩ ⟨8, by decide⟩
    (block[8] - stateMask bit)

/-- Exact three-word production edit, without any library hash call. -/
def correction (block : Vector Word 16) (bit : BitVec 5) :
    Vector Word 16 :=
  rewriteWord (changed8 block bit) ⟨0, by decide⟩ ⟨9, by decide⟩
    (block[9] - stateMask bit)

theorem correction_prefix5 (block : Vector Word 16) (bit : BitVec 5) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 5 =
      firstRoundPrefix Cryptopals.MD4.initial block 5 := by
  calc
    firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 5 =
        firstRoundPrefix Cryptopals.MD4.initial (changed8 block bit) 5 :=
      prefix_rewrite_preserves_before _ _ ⟨9, by decide⟩ _ 5 (by decide)
    _ = firstRoundPrefix Cryptopals.MD4.initial (changed5 block bit) 5 :=
      prefix_rewrite_preserves_before _ _ ⟨8, by decide⟩ _ 5 (by decide)
    _ = firstRoundPrefix Cryptopals.MD4.initial block 5 :=
      prefix_rewrite_preserves_before _ _ ⟨5, by decide⟩ _ 5 (by decide)

theorem correction_word5 (block : Vector Word 16) (bit : BitVec 5) :
    (correction block bit)[5] = block[5] + inputMask bit := by
  simp [correction, changed8, changed5, rewriteWord,
    Cryptopals.MD4.wordIndex]

theorem correction_word8 (block : Vector Word 16) (bit : BitVec 5) :
    (correction block bit)[8] = block[8] - stateMask bit := by
  simp [correction, changed8, changed5, rewriteWord,
    Cryptopals.MD4.wordIndex]

theorem correction_word9 (block : Vector Word 16) (bit : BitVec 5) :
    (correction block bit)[9] = block[9] - stateMask bit := by
  simp [correction, rewriteWord, Cryptopals.MD4.wordIndex]

theorem correction_other_word (block : Vector Word 16) (bit : BitVec 5)
    (other : Fin 16) (different : other.val ≠ 5 ∧
      other.val ≠ 8 ∧ other.val ≠ 9) :
    (correction block bit)[other.val] = block[other.val] := by
  calc
    (correction block bit)[other.val] =
        (changed8 block bit)[other.val] :=
      rewrite_preserves_other_word _ _ _ _ other
        (by simpa [correction, Cryptopals.MD4.wordIndex] using different.2.2.symm)
    _ = (changed5 block bit)[other.val] :=
      rewrite_preserves_other_word _ _ _ _ other
        (by simpa [changed8, Cryptopals.MD4.wordIndex] using different.2.1.symm)
    _ = block[other.val] :=
      rewrite_preserves_other_word _ _ _ _ other
        (by simpa [changed5, Cryptopals.MD4.wordIndex] using different.1.symm)

theorem correction_rejoins_first_round (block : Vector Word 16)
    (bit : BitVec 5)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  apply guarded_first_round_rejoins block (correction block bit) bit
  · exact (correction_prefix5 block bit).symm
  · exact correction_word5 block bit
  · exact correction_other_word block bit ⟨6, by decide⟩ (by decide)
  · exact correction_other_word block bit ⟨7, by decide⟩ (by decide)
  · exact correction_word8 block bit
  · exact correction_word9 block bit
  · exact guards
  · intro step later
    exact correction_other_word block bit step (by omega)

theorem correction_d2_exact_bit (block : Vector Word 16)
    (bit : BitVec 5)
    (d2Zero : (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] &&&
      stateMask bit = 0) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 6)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] +
        stateMask bit := by
  let before := firstRoundPrefix Cryptopals.MD4.initial block 5
  have changedOutput :
      (firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 6)[1] =
        forwardFirst before[0] before[1] before[2] before[3]
          (block[5] + inputMask bit) 7 := by
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 5)
      0 5 (correction block bit))[1] = _
    rw [correction_prefix5, first_round_step_output]
    rw [show inputWord (correction block bit) 0 5 =
      (correction block bit)[5] by
        simp [inputWord, Cryptopals.MD4.wordIndex], correction_word5]
    rfl
  have originalOutput :
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] =
        forwardFirst before[0] before[1] before[2] before[3]
          block[5] 7 := by
    change (Cryptopals.MD4.roundStep before 0 5 block)[1] = _
    rw [first_round_step_output]
    simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  have hz : forwardFirst before[0] before[1] before[2] before[3]
      block[5] 7 &&& stateMask bit = 0 := by
    rw [← originalOutput]
    exact d2Zero
  rw [changedOutput, originalOutput]
  exact first_step_m5_increment _ _ _ _ _ bit hz

theorem correction_preserves_through_d5 (block : Vector Word 16)
    (bit : BitVec 5)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit) :
    secondPrefix (correction block bit) 2 = secondPrefix block 2 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 2
    (correction_rejoins_first_round block bit guards)
  intro step earlier
  have cases : step = 0 ∨ step = 1 := by omega
  rcases cases with hstep | hstep
  · subst step
    have h := correction_other_word block bit ⟨0, by decide⟩ (by decide)
    simpa [inputWord, Cryptopals.MD4.wordIndex] using h
  · subst step
    have h := correction_other_word block bit ⟨4, by decide⟩ (by decide)
    simpa [inputWord, Cryptopals.MD4.wordIndex] using h

theorem correction_c5_output (block : Vector Word 16)
    (bit : BitVec 5)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit) :
    (secondPrefix (correction block bit) 3)[1] =
      forwardSecond (secondPrefix block 2)[0]
        (secondPrefix block 2)[1] (secondPrefix block 2)[2]
        (secondPrefix block 2)[3]
        (block[8] - stateMask bit) 9 := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix (correction block bit) 2) 1 2 (correction block bit))[1] = _
  rw [correction_preserves_through_d5 block bit guards,
    second_round_step_output]
  rw [show inputWord (correction block bit) 1 2 =
    (correction block bit)[8] by
      simp [inputWord, Cryptopals.MD4.wordIndex], correction_word8]
  simp [Cryptopals.MD4.shift]

theorem correction_c5_bit_flips (block : Vector Word 16)
    (bit : BitVec 5)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit) :
    (secondPrefix (correction block bit) 3)[1].getLsbD
      (bit + 7 + 9).toNat =
      !(secondPrefix block 3)[1].getLsbD (bit + 7 + 9).toNat := by
  rw [correction_c5_output block bit guards,
    Cryptopals.MD4C5M8Correction55.original_c5_output]
  exact Cryptopals.MD4C5M8Correction55.forward_c5_signed_bit_flips
    (secondPrefix block 2)[0] (secondPrefix block 2)[1]
    (secondPrefix block 2)[2] (secondPrefix block 2)[3]
    block[8] (bit + 7) false

theorem correction_c5_bit25_flips (block : Vector Word 16)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] (9 : BitVec 5)) :
    (secondPrefix (correction block (9 : BitVec 5)) 3)[1].getLsbD 25 =
      !(secondPrefix block 3)[1].getLsbD 25 := by
  simpa using correction_c5_bit_flips block (9 : BitVec 5) guards

theorem correction_c5_bit26_flips (block : Vector Word 16)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] (10 : BitVec 5)) :
    (secondPrefix (correction block (10 : BitVec 5)) 3)[1].getLsbD 26 =
      !(secondPrefix block 3)[1].getLsbD 26 := by
  simpa using correction_c5_bit_flips block (10 : BitVec 5) guards

theorem correction_meets_c5_bit25 (block : Vector Word 16)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] (9 : BitVec 5))
    (bad : (secondPrefix block 3)[1].getLsbD 25 ≠
      (secondPrefix block 2)[1].getLsbD 25) :
    (secondPrefix (correction block (9 : BitVec 5)) 3)[1].getLsbD 25 =
      (secondPrefix (correction block (9 : BitVec 5)) 2)[1].getLsbD 25 := by
  have hd5 := correction_preserves_through_d5 block (9 : BitVec 5) guards
  have flip := correction_c5_bit25_flips block guards
  rw [flip, hd5]
  cases hc : (secondPrefix block 3)[1].getLsbD 25 <;>
    cases hd : (secondPrefix block 2)[1].getLsbD 25 <;> simp_all

theorem correction_meets_c5_bit26 (block : Vector Word 16)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] (10 : BitVec 5))
    (bad : (secondPrefix block 3)[1].getLsbD 26 ≠
      (secondPrefix block 2)[1].getLsbD 26) :
    (secondPrefix (correction block (10 : BitVec 5)) 3)[1].getLsbD 26 =
      (secondPrefix (correction block (10 : BitVec 5)) 2)[1].getLsbD 26 := by
  have hd5 := correction_preserves_through_d5 block (10 : BitVec 5) guards
  have flip := correction_c5_bit26_flips block guards
  rw [flip, hd5]
  cases hc : (secondPrefix block 3)[1].getLsbD 26 <;>
    cases hd : (secondPrefix block 2)[1].getLsbD 26 <;> simp_all

def fixture25 : Vector Word 16 :=
  ⟨#[0xdacf12ef, 0x27397851, 0x737db933, 0xec72e436,
     0xb2ce1285, 0xd0bc4810, 0xdcc69d81, 0x5be883d7,
     0xa557f702, 0x848412e4, 0x09bf9cc4, 0x8f2015e1,
     0xb2ea6e72, 0xea39e939, 0x5e4ab17e, 0x401c38f0], by rfl⟩

def fixture26 : Vector Word 16 :=
  ⟨#[0x813af1fb, 0xece8c76a, 0xfab46f32, 0xe69259e9,
     0xa2d0eec2, 0xab2e9eda, 0x3de85d71, 0x8dbb4366,
     0x21b20688, 0x5f364ece, 0x1b9a7a01, 0xa9967ce4,
     0x319b513c, 0xd3eb4c6d, 0xf783319f, 0xeabacd83], by rfl⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture25_guards :
    prepared (firstRoundPrefix Cryptopals.MD4.initial fixture25 5)
      fixture25[5] fixture25[6] fixture25[7] (9 : BitVec 5) := by
  unfold prepared
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture26_guards :
    prepared (firstRoundPrefix Cryptopals.MD4.initial fixture26 5)
      fixture26[5] fixture26[6] fixture26[7] (10 : BitVec 5) := by
  unfold prepared
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture25_bad_bit :
    (secondPrefix fixture25 3)[1].getLsbD 25 ≠
      (secondPrefix fixture25 2)[1].getLsbD 25 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture26_bad_bit :
    (secondPrefix fixture26 3)[1].getLsbD 26 ≠
      (secondPrefix fixture26 2)[1].getLsbD 26 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture25_exact_correction :
    correction fixture25 (9 : BitVec 5) =
      (⟨#[0xdacf12ef, 0x27397851, 0x737db933, 0xec72e436,
          0xb2ce1285, 0xd0bc4a10, 0xdcc69d81, 0x5be883d7,
          0xa556f702, 0x848312e4, 0x09bf9cc4, 0x8f2015e1,
          0xb2ea6e72, 0xea39e939, 0x5e4ab17e, 0x401c38f0],
        by rfl⟩ : Vector Word 16) := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture26_exact_correction :
    correction fixture26 (10 : BitVec 5) =
      (⟨#[0x813af1fb, 0xece8c76a, 0xfab46f32, 0xe69259e9,
          0xa2d0eec2, 0xab2ea2da, 0x3de85d71, 0x8dbb4366,
          0x21b00688, 0x5f344ece, 0x1b9a7a01, 0xa9967ce4,
          0x319b513c, 0xd3eb4c6d, 0xf783319f, 0xeabacd83],
        by rfl⟩ : Vector Word 16) := by
  decide +kernel

theorem fixture25_corrected :
    (secondPrefix (correction fixture25 (9 : BitVec 5)) 3)[1].getLsbD 25 =
      (secondPrefix (correction fixture25 (9 : BitVec 5)) 2)[1].getLsbD 25 :=
  correction_meets_c5_bit25 fixture25 fixture25_guards fixture25_bad_bit

theorem fixture26_corrected :
    (secondPrefix (correction fixture26 (10 : BitVec 5)) 3)[1].getLsbD 26 =
      (secondPrefix (correction fixture26 (10 : BitVec 5)) 2)[1].getLsbD 26 :=
  correction_meets_c5_bit26 fixture26 fixture26_guards fixture26_bad_bit

end Cryptopals.MD4C5M5Correction55
