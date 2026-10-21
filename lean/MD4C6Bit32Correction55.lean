import MD4C6Correction55
import MD4Generated55
import MD4GeneralRepair55

set_option autoImplicit false

namespace Cryptopals.MD4C6Bit32Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4GeneralRepair55
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4StateShift55

abbrev Word := BitVec 32

def mask22 : Word := (1 : Word) <<< 22

theorem add_disjoint_eq_xor (value mask : Word)
    (disjoint : value &&& mask = 0) :
    value + mask = value ^^^ mask := by
  rw [BitVec.add_eq_or_of_and_eq_zero value mask disjoint]
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hz := congrArg (fun word : Word => word.getLsbD i) disjoint
  simp only [BitVec.getLsbD_and] at hz
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_xor]
  cases hv : value.getLsbD i <;> cases hm : mask.getLsbD i <;> simp_all

theorem choose_selector_xor_guard (b c d mask : Word)
    (same : c &&& mask = d &&& mask) :
    choose (b ^^^ mask) c d = choose b c d := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro i hi
  have hs := congrArg (fun word : Word => word.getLsbD i) same
  simp only [BitVec.getLsbD_and] at hs
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not, BitVec.getLsbD_xor]
  cases hb : b.getLsbD i <;> cases hc : c.getLsbD i <;>
    cases hd : d.getLsbD i <;> cases hm : mask.getLsbD i <;> simp_all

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

/-- If both choose branches agree at bit 22, turning on that selector
    bit does not change the nonlinear input to the b2 step. -/
theorem choose_selector_guard (b c d : Word)
    (zero : b &&& mask22 = 0)
    (same : c &&& mask22 = d &&& mask22) :
    choose (b + mask22) c d = choose b c d := by
  rw [add_disjoint_eq_xor b mask22 zero]
  exact choose_selector_xor_guard b c d mask22 same

/-- When the selector is zero at bit 22, the second input is ignored. -/
theorem choose_second_guard (b c d : Word)
    (zero : b &&& mask22 = 0)
    (secondZero : c &&& mask22 = 0) :
    choose b (c + mask22) d = choose b c d := by
  rw [add_disjoint_eq_xor c mask22 secondZero]
  exact choose_second_xor_guard b c d mask22 zero

/-- With a zero selector and zero third-input bit, turning on bit 22
    adds exactly 2^22 to the choose result, with no carry. -/
theorem choose_third_increment (b c d : Word)
    (selectorZero : b &&& mask22 = 0)
    (thirdZero : d &&& mask22 = 0) :
    choose b c (d + mask22) = choose b c d + mask22 := by
  rw [add_disjoint_eq_xor d mask22 thirdZero,
    choose_third_xor_guard b c d mask22 selectorZero]
  exact (add_disjoint_eq_xor (choose b c d) mask22
    (choose_disjoint b c d mask22 selectorZero thirdZero)).symm

theorem rotateLeft_xor_11 (x y : Word) :
    (x ^^^ y).rotateLeft 11 = x.rotateLeft 11 ^^^ y.rotateLeft 11 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 11 <;> simp [low, within]

private theorem rotateLeft_onehot_11 :
    (((1 : Word) <<< 11).rotateLeft 11) = mask22 := by
  decide +kernel

private theorem rotateLeft_bit_11 (value : Word) :
    (value.rotateLeft 11).getLsbD 22 = value.getLsbD 11 := by
  simp

/-- The m6 increment is at input bit 11; MD4's rotation 11 moves it to
    c2 bit 22. A zero destination bit rules out a carry chain. -/
theorem rotate11_increment (value : Word)
    (outputZero : value.rotateLeft 11 &&& mask22 = 0) :
    (value + ((1 : Word) <<< 11)).rotateLeft 11 =
      value.rotateLeft 11 + mask22 := by
  have inputBitZero : value.getLsbD 11 = false := by
    have h := BitVec.and_twoPow (value.rotateLeft 11) 22
    change value.rotateLeft 11 &&& BitVec.twoPow 32 22 = 0 at outputZero
    rw [outputZero] at h
    by_cases hb : value.getLsbD 11 = true
    · simp only [rotateLeft_bit_11, hb, ↓reduceIte] at h
      have nonzero : BitVec.twoPow 32 22 ≠ 0 := by decide
      exact (nonzero h.symm).elim
    · cases hbit : value.getLsbD 11 <;> simp_all
  have outputBitZero : (value.rotateLeft 11).getLsbD 22 = false := by
    simpa [rotateLeft_bit_11] using inputBitZero
  have inputZero : value &&& ((1 : Word) <<< 11) = 0 := by
    change value &&& BitVec.twoPow 32 11 = 0
    have h := BitVec.and_twoPow value 11
    simp only [inputBitZero] at h
    exact h
  rw [add_disjoint_eq_xor value _ inputZero,
    rotateLeft_xor_11, rotateLeft_onehot_11]
  exact (add_disjoint_eq_xor (value.rotateLeft 11) mask22 outputZero).symm

theorem first_step_m6_increment (a b c d word : Word)
    (outputZero : forwardFirst a b c d word 11 &&& mask22 = 0) :
    forwardFirst a b c d (word + ((1 : Word) <<< 11)) 11 =
      forwardFirst a b c d word 11 + mask22 := by
  unfold forwardFirst at *
  have h := rotate11_increment (a + choose b c d + word) outputZero
  simpa only [BitVec.add_assoc] using h

theorem b2_unchanged (b1 c2 d2 a2 m7 : Word)
    (c2Zero : c2 &&& mask22 = 0)
    (branchesEqual : d2 &&& mask22 = a2 &&& mask22) :
    forwardFirst b1 (c2 + mask22) d2 a2 m7 19 =
      forwardFirst b1 c2 d2 a2 m7 19 := by
  simp only [forwardFirst]
  rw [choose_selector_guard c2 d2 a2 c2Zero branchesEqual]

theorem a3_unchanged (a2 b2 c2 d2 m8 : Word)
    (b2Zero : b2 &&& mask22 = 0)
    (c2Zero : c2 &&& mask22 = 0) :
    forwardFirst a2 b2 (c2 + mask22) d2 m8 3 =
      forwardFirst a2 b2 c2 d2 m8 3 := by
  simp only [forwardFirst]
  rw [choose_second_guard b2 c2 d2 b2Zero c2Zero]

theorem d3_unchanged (d2 a3 b2 c2 m9 : Word)
    (a3Zero : a3 &&& mask22 = 0)
    (c2Zero : c2 &&& mask22 = 0) :
    forwardFirst d2 a3 b2 (c2 + mask22) (m9 - mask22) 7 =
      forwardFirst d2 a3 b2 c2 m9 7 := by
  simp only [forwardFirst]
  rw [choose_third_increment a3 b2 c2 a3Zero c2Zero]
  simp [BitVec.sub_eq_add_neg, add_assoc, add_comm, add_left_comm]

theorem c3_unchanged (c2 d3 a3 b2 m10 : Word) :
    forwardFirst (c2 + mask22) d3 a3 b2 (m10 - mask22) 11 =
      forwardFirst c2 d3 a3 b2 m10 11 := by
  simp [forwardFirst, BitVec.sub_eq_add_neg, add_assoc,
    add_comm, add_left_comm]

/-- The five consecutive first-round outputs from m6 through m10 leave
    b2, a3, d3, and c3 in the register state. -/
def localTailState (c1 d2 a2 b1 m6 m7 m8 m9 m10 : Word) :
    Cryptopals.MD4.State :=
  let c2 := forwardFirst c1 d2 a2 b1 m6 11
  let b2 := forwardFirst b1 c2 d2 a2 m7 19
  let a3 := forwardFirst a2 b2 c2 d2 m8 3
  let d3 := forwardFirst d2 a3 b2 c2 m9 7
  let c3 := forwardFirst c2 d3 a3 b2 m10 11
  ⟨#[b2, c3, d3, a3], by rfl⟩

/-- Under Naito's four prepared bit-22 guards, the exact m6/m9/m10
    assignments restore the entire register state after m10. -/
theorem local_tail_rejoins (c1 d2 a2 b1 m6 m7 m8 m9 m10 : Word)
    (c2Zero :
      forwardFirst c1 d2 a2 b1 m6 11 &&& mask22 = 0)
    (branchesEqual : d2 &&& mask22 = a2 &&& mask22)
    (b2Zero :
      forwardFirst b1 (forwardFirst c1 d2 a2 b1 m6 11)
        d2 a2 m7 19 &&& mask22 = 0)
    (a3Zero :
      forwardFirst a2
        (forwardFirst b1 (forwardFirst c1 d2 a2 b1 m6 11)
          d2 a2 m7 19)
        (forwardFirst c1 d2 a2 b1 m6 11) d2 m8 3 &&&
          mask22 = 0) :
    localTailState c1 d2 a2 b1
      (m6 + ((1 : Word) <<< 11)) m7 m8
      (m9 - mask22) (m10 - mask22) =
    localTailState c1 d2 a2 b1 m6 m7 m8 m9 m10 := by
  let c2 := forwardFirst c1 d2 a2 b1 m6 11
  let b2 := forwardFirst b1 c2 d2 a2 m7 19
  let a3 := forwardFirst a2 b2 c2 d2 m8 3
  let d3 := forwardFirst d2 a3 b2 c2 m9 7
  let c3 := forwardFirst c2 d3 a3 b2 m10 11
  let c2' := forwardFirst c1 d2 a2 b1
    (m6 + ((1 : Word) <<< 11)) 11
  let b2' := forwardFirst b1 c2' d2 a2 m7 19
  let a3' := forwardFirst a2 b2' c2' d2 m8 3
  let d3' := forwardFirst d2 a3' b2' c2' (m9 - mask22) 7
  let c3' := forwardFirst c2' d3' a3' b2' (m10 - mask22) 11
  have hc2 : c2' = c2 + mask22 :=
    first_step_m6_increment c1 d2 a2 b1 m6 c2Zero
  have hb2 : b2' = b2 := by
    change forwardFirst b1 c2' d2 a2 m7 19 = b2
    rw [hc2]
    exact b2_unchanged b1 c2 d2 a2 m7 c2Zero branchesEqual
  have ha3 : a3' = a3 := by
    change forwardFirst a2 b2' c2' d2 m8 3 = a3
    rw [hb2, hc2]
    exact a3_unchanged a2 b2 c2 d2 m8 b2Zero c2Zero
  have hd3 : d3' = d3 := by
    change forwardFirst d2 a3' b2' c2' (m9 - mask22) 7 = d3
    rw [ha3, hb2, hc2]
    exact d3_unchanged d2 a3 b2 c2 m9 a3Zero c2Zero
  have hc3 : c3' = c3 := by
    change forwardFirst c2' d3' a3' b2' (m10 - mask22) 11 = c3
    rw [hd3, ha3, hb2, hc2]
    exact c3_unchanged c2 d3 a3 b2 m10
  change (⟨#[b2', c3', d3', a3'], by rfl⟩ : Cryptopals.MD4.State) =
    ⟨#[b2, c3, d3, a3], by rfl⟩
  rw [hb2, hc3, hd3, ha3]

private def fiveFrom (state : Cryptopals.MD4.State)
    (block : Vector Word 16) : Cryptopals.MD4.State :=
  let s7 := Cryptopals.MD4.roundStep state 0 6 block
  let s8 := Cryptopals.MD4.roundStep s7 0 7 block
  let s9 := Cryptopals.MD4.roundStep s8 0 8 block
  let s10 := Cryptopals.MD4.roundStep s9 0 9 block
  Cryptopals.MD4.roundStep s10 0 10 block

private theorem prefix_as_five (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial block 11 =
      fiveFrom (firstRoundPrefix Cryptopals.MD4.initial block 6) block := by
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
        block[6] block[7] block[8] block[9] block[10] := by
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
  have h10 (s : Cryptopals.MD4.State) :
      Cryptopals.MD4.roundStep s 0 10 block =
        shiftState s (forwardFirst s[0] s[1] s[2] s[3] block[10] 11) := by
    simpa only [show Cryptopals.MD4.shift 0 10 = 11 by decide]
      using round_step_local s block ⟨10, by decide⟩
  simp only [fiveFrom, h6, h7, h8, h9, h10]
  rfl

theorem prefix11_as_local_tail (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial block 11 =
      localTailState
        (firstRoundPrefix Cryptopals.MD4.initial block 6)[0]
        (firstRoundPrefix Cryptopals.MD4.initial block 6)[1]
        (firstRoundPrefix Cryptopals.MD4.initial block 6)[2]
        (firstRoundPrefix Cryptopals.MD4.initial block 6)[3]
        block[6] block[7] block[8] block[9] block[10] := by
  rw [prefix_as_five]
  exact five_as_local _ block

/-- The four bit-22 guards required by Naito's m6/m9/m10 compensation. -/
def c6Prepared (state : Cryptopals.MD4.State) (m6 m7 m8 : Word) : Prop :=
  let c2 := forwardFirst state[0] state[1] state[2] state[3] m6 11
  let b2 := forwardFirst state[3] c2 state[1] state[2] m7 19
  let a3 := forwardFirst state[2] b2 c2 state[1] m8 3
  c2 &&& mask22 = 0 ∧
    state[1] &&& mask22 = state[2] &&& mask22 ∧
    b2 &&& mask22 = 0 ∧
    a3 &&& mask22 = 0

/-- The guarded word updates rejoin the actual MD4 first-round trace
    at step eleven for arbitrary blocks sharing the preceding state. -/
theorem guarded_prefix11_rejoins (left right : Vector Word 16)
    (samePrior : firstRoundPrefix Cryptopals.MD4.initial left 6 =
      firstRoundPrefix Cryptopals.MD4.initial right 6)
    (word6 : right[6] = left[6] + ((1 : Word) <<< 11))
    (word7 : right[7] = left[7])
    (word8 : right[8] = left[8])
    (word9 : right[9] = left[9] - mask22)
    (word10 : right[10] = left[10] - mask22)
    (prepared : c6Prepared
      (firstRoundPrefix Cryptopals.MD4.initial left 6)
      left[6] left[7] left[8]) :
    firstRoundPrefix Cryptopals.MD4.initial right 11 =
      firstRoundPrefix Cryptopals.MD4.initial left 11 := by
  rcases prepared with ⟨c2Zero, branchesEqual, b2Zero, a3Zero⟩
  rw [prefix11_as_local_tail right, prefix11_as_local_tail left]
  rw [← samePrior, word6, word7, word8, word9, word10]
  exact local_tail_rejoins _ _ _ _ _ _ _ _ _
    c2Zero branchesEqual b2Zero a3Zero

/-- Unchanged words m11–m15 extend the guarded rejoin through all sixteen
    first-round steps, for any prepared block satisfying the path guards. -/
theorem guarded_first_round_rejoins (left right : Vector Word 16)
    (samePrior : firstRoundPrefix Cryptopals.MD4.initial left 6 =
      firstRoundPrefix Cryptopals.MD4.initial right 6)
    (word6 : right[6] = left[6] + ((1 : Word) <<< 11))
    (word7 : right[7] = left[7])
    (word8 : right[8] = left[8])
    (word9 : right[9] = left[9] - mask22)
    (word10 : right[10] = left[10] - mask22)
    (prepared : c6Prepared
      (firstRoundPrefix Cryptopals.MD4.initial left 6)
      left[6] left[7] left[8])
    (laterWords : ∀ step : Fin 16, 11 ≤ step.val →
      right[step.val] = left[step.val]) :
    firstRoundPrefix Cryptopals.MD4.initial right 16 =
      firstRoundPrefix Cryptopals.MD4.initial left 16 := by
  have joined := guarded_prefix11_rejoins left right samePrior
    word6 word7 word8 word9 word10 prepared
  simpa using first_round_rejoin_continues_from
    Cryptopals.MD4.initial right left 11 5 (by omega) joined laterWords

/-- The already certified generated collision block, now as a fixed-size
    vector for the word-level correction proofs. -/
def generatedBlock : Vector Word 16 :=
  ⟨Cryptopals.MD4Generated55.generatedLeft.toArray, by decide⟩

/-- A prepared branch witness: reverse the m6 update and use ordinary
    four-word backward repair, preserving the later first-round outputs. -/
def preparedBlock : Vector Word 16 :=
  modifyAndRepair Cryptopals.MD4.initial generatedBlock
    ⟨6, by decide⟩ (generatedBlock[6] - ((1 : Word) <<< 11))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_fixture_guards :
    (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 7)[1] &&&
      mask22 = 0 ∧
    (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 8)[1] &&&
      mask22 = 0 ∧
    (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 9)[1] &&&
      mask22 = 0 ∧
    (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 6)[1] &&&
      mask22 =
      (firstRoundPrefix Cryptopals.MD4.initial preparedBlock 5)[1] &&&
        mask22 ∧
    (secondPrefix preparedBlock 7)[1].getLsbD 31 =
      (secondPrefix preparedBlock 6)[1].getLsbD 31 := by
  decide +kernel

/-- The three handwritten assignments in Naito's special c6 bit-32 branch.
    The guarded five-step algebra is proved above; the concrete guarded
    block is certified below. -/
def specialCorrection (block : Vector Word 16) : Vector Word 16 :=
  let changedM6 := rewriteWord block ⟨0, by decide⟩
    ⟨6, by decide⟩ (block[6] + ((1 : Word) <<< 11))
  let changedM9 := rewriteWord changedM6 ⟨0, by decide⟩
    ⟨9, by decide⟩ (block[9] - ((1 : Word) <<< 22))
  rewriteWord changedM9 ⟨0, by decide⟩
    ⟨10, by decide⟩ (block[10] - ((1 : Word) <<< 22))

theorem special_correction_preserves_prefix6 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial (specialCorrection block) 6 =
      firstRoundPrefix Cryptopals.MD4.initial block 6 := by
  let changed6 := rewriteWord block ⟨0, by decide⟩
    ⟨6, by decide⟩ (block[6] + ((1 : Word) <<< 11))
  let changed9 := rewriteWord changed6 ⟨0, by decide⟩
    ⟨9, by decide⟩ (block[9] - mask22)
  calc
    firstRoundPrefix Cryptopals.MD4.initial (specialCorrection block) 6 =
        firstRoundPrefix Cryptopals.MD4.initial
          (rewriteWord changed9 ⟨0, by decide⟩
            ⟨10, by decide⟩ (block[10] - mask22)) 6 := by rfl
    _ = firstRoundPrefix Cryptopals.MD4.initial changed9 6 :=
      prefix_rewrite_preserves_before _ _ ⟨10, by decide⟩ _ 6 (by decide)
    _ = firstRoundPrefix Cryptopals.MD4.initial changed6 6 :=
      prefix_rewrite_preserves_before _ _ ⟨9, by decide⟩ _ 6 (by decide)
    _ = firstRoundPrefix Cryptopals.MD4.initial block 6 :=
      prefix_rewrite_preserves_before _ _ ⟨6, by decide⟩ _ 6 (by decide)

theorem special_correction_preserves_other_word (block : Vector Word 16)
    (other : Fin 16) (not6 : other.val ≠ 6)
    (not9 : other.val ≠ 9) (not10 : other.val ≠ 10) :
    (specialCorrection block)[other.val] = block[other.val] := by
  let changed6 := rewriteWord block ⟨0, by decide⟩
    ⟨6, by decide⟩ (block[6] + ((1 : Word) <<< 11))
  let changed9 := rewriteWord changed6 ⟨0, by decide⟩
    ⟨9, by decide⟩ (block[9] - mask22)
  calc
    (specialCorrection block)[other.val] =
        (rewriteWord changed9 ⟨0, by decide⟩
          ⟨10, by decide⟩ (block[10] - mask22))[other.val] := by rfl
    _ = changed9[other.val] :=
      rewrite_preserves_other_word _ _ _ _ other
        (by simpa [Cryptopals.MD4.wordIndex] using not10.symm)
    _ = changed6[other.val] :=
      rewrite_preserves_other_word _ _ _ _ other
        (by simpa [Cryptopals.MD4.wordIndex] using not9.symm)
    _ = block[other.val] :=
      rewrite_preserves_other_word _ _ _ _ other
        (by simpa [Cryptopals.MD4.wordIndex] using not6.symm)

theorem special_correction_word6 (block : Vector Word 16) :
    (specialCorrection block)[6] = block[6] + ((1 : Word) <<< 11) := by
  simp [specialCorrection, rewriteWord, Cryptopals.MD4.wordIndex]

theorem special_correction_word9 (block : Vector Word 16) :
    (specialCorrection block)[9] = block[9] - mask22 := by
  simp [specialCorrection, rewriteWord, Cryptopals.MD4.wordIndex, mask22]

theorem special_correction_word10 (block : Vector Word 16) :
    (specialCorrection block)[10] = block[10] - mask22 := by
  simp [specialCorrection, rewriteWord, Cryptopals.MD4.wordIndex, mask22]

/-- The exact three-word correction used by Python and C# leaves the full
    first-round MD4 state unchanged whenever its prepared bit guards hold. -/
theorem special_correction_preserves_first_round (block : Vector Word 16)
    (prepared : c6Prepared
      (firstRoundPrefix Cryptopals.MD4.initial block 6)
      block[6] block[7] block[8]) :
    firstRoundPrefix Cryptopals.MD4.initial (specialCorrection block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  apply guarded_first_round_rejoins block (specialCorrection block)
  · exact (special_correction_preserves_prefix6 block).symm
  · exact special_correction_word6 block
  · exact special_correction_preserves_other_word block ⟨7, by decide⟩
      (by decide) (by decide) (by decide)
  · exact special_correction_preserves_other_word block ⟨8, by decide⟩
      (by decide) (by decide) (by decide)
  · exact special_correction_word9 block
  · exact special_correction_word10 block
  · exact prepared
  · intro step later
    exact special_correction_preserves_other_word block step
      (by omega) (by omega) (by omega)

/-- The second round reads m0, m4, m8, m12, m1 and m5 before c6.
    None is among the three corrected words, so the state through d6
    also agrees for every prepared block. -/
theorem special_correction_preserves_through_d6 (block : Vector Word 16)
    (prepared : c6Prepared
      (firstRoundPrefix Cryptopals.MD4.initial block 6)
      block[6] block[7] block[8]) :
    secondPrefix (specialCorrection block) 6 = secondPrefix block 6 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 6
    (special_correction_preserves_first_round block prepared)
  intro step before
  have cases : step = 0 ∨ step = 1 ∨ step = 2 ∨
      step = 3 ∨ step = 4 ∨ step = 5 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      special_correction_preserves_other_word block ⟨0, by decide⟩
        (by decide) (by decide) (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      special_correction_preserves_other_word block ⟨4, by decide⟩
        (by decide) (by decide) (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      special_correction_preserves_other_word block ⟨8, by decide⟩
        (by decide) (by decide) (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      special_correction_preserves_other_word block ⟨12, by decide⟩
        (by decide) (by decide) (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      special_correction_preserves_other_word block ⟨1, by decide⟩
        (by decide) (by decide) (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      special_correction_preserves_other_word block ⟨5, by decide⟩
        (by decide) (by decide) (by decide)

theorem special_correction_preserves_through_c5 (block : Vector Word 16)
    (prepared : c6Prepared
      (firstRoundPrefix Cryptopals.MD4.initial block 6)
      block[6] block[7] block[8]) :
    secondPrefix (specialCorrection block) 3 = secondPrefix block 3 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 3
    (special_correction_preserves_first_round block prepared)
  intro step before
  have cases : step = 0 ∨ step = 1 ∨ step = 2 := by omega
  rcases cases with rfl | rfl | rfl
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      special_correction_preserves_other_word block ⟨0, by decide⟩
        (by decide) (by decide) (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      special_correction_preserves_other_word block ⟨4, by decide⟩
        (by decide) (by decide) (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      special_correction_preserves_other_word block ⟨8, by decide⟩
        (by decide) (by decide) (by decide)

/-- The only new input at c6 is m9 minus 2^22; the unchanged d6 state
    supplies the other four inputs to the actual second-round step. -/
theorem special_correction_c6_output (block : Vector Word 16)
    (prepared : c6Prepared
      (firstRoundPrefix Cryptopals.MD4.initial block 6)
      block[6] block[7] block[8]) :
    (secondPrefix (specialCorrection block) 7)[1] =
      forwardSecond (secondPrefix block 6)[0] (secondPrefix block 6)[1]
        (secondPrefix block 6)[2] (secondPrefix block 6)[3]
        (block[9] - mask22) 9 := by
  have preserved := special_correction_preserves_through_d6 block prepared
  change (Cryptopals.MD4.roundStep
    (secondPrefix (specialCorrection block) 6) 1 6
    (specialCorrection block))[1] = _
  rw [preserved, second_round_step_output]
  rw [show inputWord (specialCorrection block) 1 6 =
      block[9] - mask22 by
        simpa [inputWord, Cryptopals.MD4.wordIndex] using
          special_correction_word9 block]
  rfl

private theorem no_carry_to_bit22 (value : BitVec 32) :
    BitVec.carry 22 value (-mask22) false = false := by
  have h : ((-mask22 : BitVec 32).toNat % 2^22) = 0 := by decide
  have bound : value.toNat % 2^22 < 2^22 := Nat.mod_lt _ (by decide)
  simp only [BitVec.carry, Bool.toNat_false, Nat.add_zero, h]
  exact decide_eq_false (by omega)

theorem subtract_flips_bit22 (value : BitVec 32) :
    (value - mask22).getLsbD 22 = !value.getLsbD 22 := by
  rw [sub_eq_add_neg, BitVec.getLsbD_add (by decide)]
  have h : (-mask22).getLsbD 22 = true := by decide
  rw [h, no_carry_to_bit22]
  cases value.getLsbD 22 <;> rfl

theorem rotate9_high_bit (value : BitVec 32) :
    (value.rotateLeft 9).getLsbD 31 = value.getLsbD 22 := by
  simp

theorem c6_high_bit_flips (a b c d word : BitVec 32) :
    (forwardSecond a b c d (word - mask22) 9).getLsbD 31 =
      !(forwardSecond a b c d word 9).getLsbD 31 := by
  have preimage :
      a + majority b c d + (word - mask22) + 0x5a827999 =
        (a + majority b c d + word + 0x5a827999) - mask22 := by
    simp [sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  simp only [forwardSecond, forwardWord, preimage, rotate9_high_bit,
    subtract_flips_bit22]

/-- On the actual MD4 trace, the guarded correction always toggles c6's
    high bit. Carries can change other bits but cannot prevent this one. -/
theorem special_correction_c6_high_bit_flips (block : Vector Word 16)
    (prepared : c6Prepared
      (firstRoundPrefix Cryptopals.MD4.initial block 6)
      block[6] block[7] block[8]) :
    (secondPrefix (specialCorrection block) 7)[1].getLsbD 31 =
      !(secondPrefix block 7)[1].getLsbD 31 := by
  rw [special_correction_c6_output block prepared]
  have original : (secondPrefix block 7)[1] =
      forwardSecond (secondPrefix block 6)[0] (secondPrefix block 6)[1]
        (secondPrefix block 6)[2] (secondPrefix block 6)[3]
        block[9] 9 := by
    change (Cryptopals.MD4.roundStep
      (secondPrefix block 6) 1 6 block)[1] = _
    rw [second_round_step_output]
    rw [show inputWord block 1 6 = block[9] by
      simp [inputWord, Cryptopals.MD4.wordIndex]]
    rfl
  rw [original]
  exact c6_high_bit_flips _ _ _ _ _

/-- If c6 initially agrees with d6 at bit 32, this correction necessarily
    establishes the required opposite-bit condition. -/
theorem special_correction_meets_c6_bit32 (block : Vector Word 16)
    (prepared : c6Prepared
      (firstRoundPrefix Cryptopals.MD4.initial block 6)
      block[6] block[7] block[8])
    (bad : (secondPrefix block 7)[1].getLsbD 31 =
      (secondPrefix block 6)[1].getLsbD 31) :
    (secondPrefix (specialCorrection block) 7)[1].getLsbD 31 ≠
      (secondPrefix (specialCorrection block) 6)[1].getLsbD 31 := by
  rw [special_correction_c6_high_bit_flips block prepared,
    special_correction_preserves_through_d6 block prepared, bad]
  cases (secondPrefix block 6)[1].getLsbD 31 <;> decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_fixture_round_trip :
    specialCorrection preparedBlock = generatedBlock := by
  decide +kernel

theorem prepared_fixture_first_round_rejoins :
    firstRoundPrefix Cryptopals.MD4.initial
      (specialCorrection preparedBlock) 16 =
      firstRoundPrefix Cryptopals.MD4.initial generatedBlock 16 := by
  rw [prepared_fixture_round_trip]

theorem prepared_fixture_c6_bit32_correct :
    (secondPrefix (specialCorrection preparedBlock) 7)[1].getLsbD 31 ≠
      (secondPrefix (specialCorrection preparedBlock) 6)[1].getLsbD 31 := by
  rw [prepared_fixture_round_trip]
  decide +kernel

end Cryptopals.MD4C6Bit32Correction55
