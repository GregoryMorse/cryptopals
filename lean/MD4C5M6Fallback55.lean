import MD4C5M5Correction55

set_option autoImplicit false

namespace Cryptopals.MD4C5M6Fallback55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4C5M5Correction55
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4C6Bit32Correction55
open Cryptopals.MD4StateShift55

abbrev Word := BitVec 32

/-- The inverse first-round word restores c2 after the m5 edit, even when
    the a2/b1 selector equality used by the three-word route is absent. -/
def repairedM6 (d1 a2 b1 c1 m5 m6 : Word) (bit : BitVec 5) : Word :=
  let d2 := forwardFirst d1 a2 b1 c1 m5 7
  let c2 := forwardFirst c1 d2 a2 b1 m6 11
  let changedD2 := forwardFirst d1 a2 b1 c1 (m5 + inputMask bit) 7
  recoverFirstWord c1 changedD2 a2 b1 c2 11

theorem repaired_c2 (d1 a2 b1 c1 m5 m6 : Word) (bit : BitVec 5) :
    forwardFirst c1
      (forwardFirst d1 a2 b1 c1 (m5 + inputMask bit) 7)
      a2 b1 (repairedM6 d1 a2 b1 c1 m5 m6 bit) 11 =
    forwardFirst c1 (forwardFirst d1 a2 b1 c1 m5 7)
      a2 b1 m6 11 := by
  unfold repairedM6
  exact force_first_word _ _ _ _ _ 11 (by simp [validRotation])

/-- The inverse m6 repair removes the a2/b1 selector requirement. The other
    three bit guards still protect b2 and make the m8/m9 cancellation exact. -/
theorem local_tail_rejoins (d1 a2 b1 c1 m5 m6 m7 m8 m9 : Word)
    (bit : BitVec 5)
    (d2Zero : forwardFirst d1 a2 b1 c1 m5 7 &&& stateMask bit = 0)
    (c2Zero : forwardFirst c1
      (forwardFirst d1 a2 b1 c1 m5 7) a2 b1 m6 11 &&&
        stateMask bit = 0)
    (b2Zero : forwardFirst b1
      (forwardFirst c1 (forwardFirst d1 a2 b1 c1 m5 7) a2 b1 m6 11)
      (forwardFirst d1 a2 b1 c1 m5 7) a2 m7 19 &&&
        stateMask bit = 0) :
    Cryptopals.MD4C5M5Correction55.localTailState d1 a2 b1 c1 (m5 + inputMask bit)
      (repairedM6 d1 a2 b1 c1 m5 m6 bit) m7
      (m8 - stateMask bit) (m9 - stateMask bit) =
    Cryptopals.MD4C5M5Correction55.localTailState d1 a2 b1 c1 m5 m6 m7 m8 m9 := by
  let mask := stateMask bit
  let d2 := forwardFirst d1 a2 b1 c1 m5 7
  let c2 := forwardFirst c1 d2 a2 b1 m6 11
  let b2 := forwardFirst b1 c2 d2 a2 m7 19
  let a3 := forwardFirst a2 b2 c2 d2 m8 3
  let d3 := forwardFirst d2 a3 b2 c2 m9 7
  let d2' := forwardFirst d1 a2 b1 c1 (m5 + inputMask bit) 7
  let c2' := forwardFirst c1 d2' a2 b1
    (repairedM6 d1 a2 b1 c1 m5 m6 bit) 11
  let b2' := forwardFirst b1 c2' d2' a2 m7 19
  let a3' := forwardFirst a2 b2' c2' d2' (m8 - mask) 3
  let d3' := forwardFirst d2' a3' b2' c2' (m9 - mask) 7
  have hd2 : d2' = d2 + mask :=
    first_step_m5_increment d1 a2 b1 c1 m5 bit d2Zero
  have hc2 : c2' = c2 := repaired_c2 d1 a2 b1 c1 m5 m6 bit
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

/-- Three guards suffice because m6 is solved by inversion rather than
    relying on equality between the a2 and b1 selector branches. -/
def prepared (state : Cryptopals.MD4.State)
    (m5 m6 m7 : Word) (bit : BitVec 5) : Prop :=
  let d2 := forwardFirst state[0] state[1] state[2] state[3] m5 7
  let c2 := forwardFirst state[3] d2 state[1] state[2] m6 11
  let b2 := forwardFirst state[2] c2 d2 state[1] m7 19
  d2 &&& stateMask bit = 0 ∧
    c2 &&& stateMask bit = 0 ∧
    b2 &&& stateMask bit = 0

theorem guarded_prefix10_rejoins (left right : Vector Word 16)
    (bit : BitVec 5)
    (samePrior : firstRoundPrefix Cryptopals.MD4.initial left 5 =
      firstRoundPrefix Cryptopals.MD4.initial right 5)
    (word5 : right[5] = left[5] + inputMask bit)
    (word6 : right[6] = repairedM6
      (firstRoundPrefix Cryptopals.MD4.initial left 5)[0]
      (firstRoundPrefix Cryptopals.MD4.initial left 5)[1]
      (firstRoundPrefix Cryptopals.MD4.initial left 5)[2]
      (firstRoundPrefix Cryptopals.MD4.initial left 5)[3]
      left[5] left[6] bit)
    (word7 : right[7] = left[7])
    (word8 : right[8] = left[8] - stateMask bit)
    (word9 : right[9] = left[9] - stateMask bit)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial left 5)
      left[5] left[6] left[7] bit) :
    firstRoundPrefix Cryptopals.MD4.initial right 10 =
      firstRoundPrefix Cryptopals.MD4.initial left 10 := by
  rcases guards with ⟨d2Zero, c2Zero, b2Zero⟩
  rw [prefix10_as_local_tail right, prefix10_as_local_tail left]
  rw [← samePrior, word5, word6, word7, word8, word9]
  exact local_tail_rejoins _ _ _ _ _ _ _ _ _ bit
    d2Zero c2Zero b2Zero

theorem guarded_first_round_rejoins (left right : Vector Word 16)
    (bit : BitVec 5)
    (samePrior : firstRoundPrefix Cryptopals.MD4.initial left 5 =
      firstRoundPrefix Cryptopals.MD4.initial right 5)
    (word5 : right[5] = left[5] + inputMask bit)
    (word6 : right[6] = repairedM6
      (firstRoundPrefix Cryptopals.MD4.initial left 5)[0]
      (firstRoundPrefix Cryptopals.MD4.initial left 5)[1]
      (firstRoundPrefix Cryptopals.MD4.initial left 5)[2]
      (firstRoundPrefix Cryptopals.MD4.initial left 5)[3]
      left[5] left[6] bit)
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

def correctionWord6 (block : Vector Word 16) (bit : BitVec 5) : Word :=
  let state := firstRoundPrefix Cryptopals.MD4.initial block 5
  repairedM6 state[0] state[1] state[2] state[3]
    block[5] block[6] bit

/-- The handwritten production edit: m5 changes d2, inverse m6 restores c2,
    and the one-hot m8/m9 changes cancel the propagated d2 bit. -/
def correction (block : Vector Word 16) (bit : BitVec 5) :
    Vector Word 16 :=
  rewriteWord (Cryptopals.MD4C5M5Correction55.correction block bit)
    ⟨0, by decide⟩ ⟨6, by decide⟩ (correctionWord6 block bit)

theorem correction_prefix5 (block : Vector Word 16) (bit : BitVec 5) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 5 =
      firstRoundPrefix Cryptopals.MD4.initial block 5 := by
  calc
    firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 5 =
        firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4C5M5Correction55.correction block bit) 5 :=
      prefix_rewrite_preserves_before _ _ ⟨6, by decide⟩ _ 5 (by decide)
    _ = _ := Cryptopals.MD4C5M5Correction55.correction_prefix5 block bit

theorem correction_preserves_early_prefix (block : Vector Word 16)
    (bit : BitVec 5) (count : Nat) (early : count ≤ 5) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block bit) count =
      firstRoundPrefix Cryptopals.MD4.initial block count := by
  unfold correction Cryptopals.MD4C5M5Correction55.correction
    Cryptopals.MD4C5M5Correction55.changed8
    Cryptopals.MD4C5M5Correction55.changed5
  rw [prefix_rewrite_preserves_before _ _ ⟨6, by decide⟩ _ count
      (by change count ≤ 6; omega),
    prefix_rewrite_preserves_before _ _ ⟨9, by decide⟩ _ count
      (by change count ≤ 9; omega),
    prefix_rewrite_preserves_before _ _ ⟨8, by decide⟩ _ count
      (by change count ≤ 8; omega),
    prefix_rewrite_preserves_before _ _ ⟨5, by decide⟩ _ count early]

theorem correction_word5 (block : Vector Word 16) (bit : BitVec 5) :
    (correction block bit)[5] = block[5] + inputMask bit := by
  calc
    (correction block bit)[5] =
        (Cryptopals.MD4C5M5Correction55.correction block bit)[5] :=
      rewrite_preserves_other_word _ _ _ _ ⟨5, by decide⟩ (by decide)
    _ = _ := Cryptopals.MD4C5M5Correction55.correction_word5 block bit

theorem correction_word6 (block : Vector Word 16) (bit : BitVec 5) :
    (correction block bit)[6] = correctionWord6 block bit := by
  simp [correction, rewriteWord, Cryptopals.MD4.wordIndex]

theorem correction_word8 (block : Vector Word 16) (bit : BitVec 5) :
    (correction block bit)[8] = block[8] - stateMask bit := by
  calc
    (correction block bit)[8] =
        (Cryptopals.MD4C5M5Correction55.correction block bit)[8] :=
      rewrite_preserves_other_word _ _ _ _ ⟨8, by decide⟩ (by decide)
    _ = _ := Cryptopals.MD4C5M5Correction55.correction_word8 block bit

theorem correction_word9 (block : Vector Word 16) (bit : BitVec 5) :
    (correction block bit)[9] = block[9] - stateMask bit := by
  calc
    (correction block bit)[9] =
        (Cryptopals.MD4C5M5Correction55.correction block bit)[9] :=
      rewrite_preserves_other_word _ _ _ _ ⟨9, by decide⟩ (by decide)
    _ = _ := Cryptopals.MD4C5M5Correction55.correction_word9 block bit

theorem correction_other_word (block : Vector Word 16) (bit : BitVec 5)
    (other : Fin 16) (different : other.val ≠ 5 ∧ other.val ≠ 6 ∧
      other.val ≠ 8 ∧ other.val ≠ 9) :
    (correction block bit)[other.val] = block[other.val] := by
  calc
    (correction block bit)[other.val] =
        (Cryptopals.MD4C5M5Correction55.correction block bit)[other.val] :=
      rewrite_preserves_other_word _ _ _ _ other
        (by simpa [correction, Cryptopals.MD4.wordIndex] using different.2.1.symm)
    _ = _ := Cryptopals.MD4C5M5Correction55.correction_other_word
      block bit other ⟨different.1, different.2.2⟩

theorem correction_rejoins_first_round (block : Vector Word 16)
    (bit : BitVec 5)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  apply guarded_first_round_rejoins block (correction block bit) bit
  · exact (correction_prefix5 block bit).symm
  · exact correction_word5 block bit
  · exact correction_word6 block bit
  · exact correction_other_word block bit ⟨7, by decide⟩ (by decide)
  · exact correction_word8 block bit
  · exact correction_word9 block bit
  · exact guards
  · intro step later
    exact correction_other_word block bit step (by omega)

theorem correction_rejoins_prefix14 (block : Vector Word 16)
    (bit : BitVec 5)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 14 =
      firstRoundPrefix Cryptopals.MD4.initial block 14 := by
  have joined := guarded_prefix10_rejoins block (correction block bit) bit
    (correction_prefix5 block bit).symm
    (correction_word5 block bit)
    (correction_word6 block bit)
    (correction_other_word block bit ⟨7, by decide⟩ (by decide))
    (correction_word8 block bit)
    (correction_word9 block bit)
    guards
  simpa using first_round_rejoin_continues_from
    Cryptopals.MD4.initial (correction block bit) block 10 4
    (by omega) joined (by
      intro step later
      exact correction_other_word block bit step (by omega))

theorem correction_d2_exact_bit (block : Vector Word 16)
    (bit : BitVec 5)
    (d2Zero : (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] &&&
      stateMask bit = 0) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 6)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] +
        stateMask bit := by
  have hprefix : firstRoundPrefix Cryptopals.MD4.initial
      (correction block bit) 6 =
      firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4C5M5Correction55.correction block bit) 6 :=
    prefix_rewrite_preserves_before _ _ ⟨6, by decide⟩ _ 6 (by decide)
  rw [hprefix]
  exact Cryptopals.MD4C5M5Correction55.correction_d2_exact_bit
    block bit d2Zero

theorem first_round_d2_output (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] =
      let state := firstRoundPrefix Cryptopals.MD4.initial block 5
      forwardFirst state[0] state[1] state[2] state[3] block[5] 7 := by
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial block 5) 0 5 block)[1] = _
  rw [first_round_step_output]
  simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]

/-- Expose c2 as the two local first-round outputs from the prefix-5 state. -/
theorem first_round_c2_output (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial block 7)[1] =
      let state := firstRoundPrefix Cryptopals.MD4.initial block 5
      let d2 := forwardFirst state[0] state[1] state[2] state[3] block[5] 7
      forwardFirst state[3] d2 state[1] state[2] block[6] 11 := by
  have state6 : firstRoundPrefix Cryptopals.MD4.initial block 6 =
      shiftState (firstRoundPrefix Cryptopals.MD4.initial block 5)
        (forwardFirst
          (firstRoundPrefix Cryptopals.MD4.initial block 5)[0]
          (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
          (firstRoundPrefix Cryptopals.MD4.initial block 5)[2]
          (firstRoundPrefix Cryptopals.MD4.initial block 5)[3]
          block[5] 7) := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 5]
    congr 1
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 5) 0 5 block)[1] = _
    rw [first_round_step_output]
    simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial block 6) 0 6 block)[1] = _
  rw [first_round_step_output, state6]
  simp [shiftState, inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]

theorem first_round_b2_output (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] =
      let state := firstRoundPrefix Cryptopals.MD4.initial block 5
      let d2 := forwardFirst state[0] state[1] state[2] state[3] block[5] 7
      let c2 := forwardFirst state[3] d2 state[1] state[2] block[6] 11
      forwardFirst state[2] c2 d2 state[1] block[7] 19 := by
  let state := firstRoundPrefix Cryptopals.MD4.initial block 5
  let d2 := forwardFirst state[0] state[1] state[2] state[3] block[5] 7
  let c2 := forwardFirst state[3] d2 state[1] state[2] block[6] 11
  have state7 : firstRoundPrefix Cryptopals.MD4.initial block 7 =
      shiftState (shiftState state d2) c2 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 6,
      first_round_c2_output,
      first_prefix_succ_is_shift Cryptopals.MD4.initial block 5,
      first_round_d2_output]
  have read7 : inputWord block 0 7 = block[7] := by
    simp [inputWord, Cryptopals.MD4.wordIndex]
  have rotate7 : Cryptopals.MD4.shift 0 7 = 19 := by decide
  calc
    (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] =
        forwardFirst
          (firstRoundPrefix Cryptopals.MD4.initial block 7)[0]
          (firstRoundPrefix Cryptopals.MD4.initial block 7)[1]
          (firstRoundPrefix Cryptopals.MD4.initial block 7)[2]
          (firstRoundPrefix Cryptopals.MD4.initial block 7)[3]
          (inputWord block 0 7) (Cryptopals.MD4.shift 0 7) := by
      change (Cryptopals.MD4.roundStep
        (firstRoundPrefix Cryptopals.MD4.initial block 7) 0 7 block)[1] = _
      exact first_round_step_output _ _ _
    _ = forwardFirst state[2] c2 d2 state[1] block[7] 19 := by
      rw [state7, read7, rotate7]
      simp [shiftState]

theorem correction_b2_replayed (block : Vector Word 16)
    (bit : BitVec 5)
    (ready : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 8)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] := by
  let state := firstRoundPrefix Cryptopals.MD4.initial block 5
  let d2 := forwardFirst state[0] state[1] state[2] state[3] block[5] 7
  let c2 := forwardFirst state[3] d2 state[1] state[2] block[6] 11
  obtain ⟨d2Zero, c2Zero, _⟩ := ready
  have newC2 : forwardFirst state[3]
      (forwardFirst state[0] state[1] state[2] state[3]
        (block[5] + inputMask bit) 7)
      state[1] state[2] (correctionWord6 block bit) 11 = c2 := by
    exact repaired_c2 state[0] state[1] state[2] state[3]
      block[5] block[6] bit
  have newD2 : forwardFirst state[0] state[1] state[2] state[3]
      (block[5] + inputMask bit) 7 = d2 + stateMask bit :=
    Cryptopals.MD4C5M5Correction55.first_step_m5_increment
      state[0] state[1] state[2] state[3] block[5] bit d2Zero
  rw [first_round_b2_output, first_round_b2_output,
    correction_prefix5, correction_word5, correction_word6,
    correction_other_word block bit ⟨7, by decide⟩ (by decide)]
  change forwardFirst state[2]
    (forwardFirst state[3]
      (forwardFirst state[0] state[1] state[2] state[3]
        (block[5] + inputMask bit) 7)
      state[1] state[2] (correctionWord6 block bit) 11)
    (forwardFirst state[0] state[1] state[2] state[3]
      (block[5] + inputMask bit) 7)
    state[1] block[7] 19 = forwardFirst state[2] c2 d2 state[1] block[7] 19
  rw [newC2, newD2]
  exact Cryptopals.MD4C5M5Correction55.b2_unchanged
    state[2] c2 d2 state[1] block[7] (stateMask bit) d2Zero c2Zero

theorem first_round_a3_output (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] =
      let state := firstRoundPrefix Cryptopals.MD4.initial block 5
      let d2 := forwardFirst state[0] state[1] state[2] state[3] block[5] 7
      let c2 := forwardFirst state[3] d2 state[1] state[2] block[6] 11
      let b2 := forwardFirst state[2] c2 d2 state[1] block[7] 19
      forwardFirst state[1] b2 c2 d2 block[8] 3 := by
  let state := firstRoundPrefix Cryptopals.MD4.initial block 5
  let d2 := forwardFirst state[0] state[1] state[2] state[3] block[5] 7
  let c2 := forwardFirst state[3] d2 state[1] state[2] block[6] 11
  let b2 := forwardFirst state[2] c2 d2 state[1] block[7] 19
  have state8 : firstRoundPrefix Cryptopals.MD4.initial block 8 =
      shiftState (shiftState (shiftState state d2) c2) b2 := by
    rw [first_prefix_succ_is_shift Cryptopals.MD4.initial block 7,
      first_round_b2_output,
      first_prefix_succ_is_shift Cryptopals.MD4.initial block 6,
      first_round_c2_output,
      first_prefix_succ_is_shift Cryptopals.MD4.initial block 5,
      first_round_d2_output]
  have read8 : inputWord block 0 8 = block[8] := by
    simp [inputWord, Cryptopals.MD4.wordIndex]
  have rotate8 : Cryptopals.MD4.shift 0 8 = 3 := by decide
  calc
    (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] =
        forwardFirst
          (firstRoundPrefix Cryptopals.MD4.initial block 8)[0]
          (firstRoundPrefix Cryptopals.MD4.initial block 8)[1]
          (firstRoundPrefix Cryptopals.MD4.initial block 8)[2]
          (firstRoundPrefix Cryptopals.MD4.initial block 8)[3]
          (inputWord block 0 8) (Cryptopals.MD4.shift 0 8) := by
      change (Cryptopals.MD4.roundStep
        (firstRoundPrefix Cryptopals.MD4.initial block 8) 0 8 block)[1] = _
      exact first_round_step_output _ _ _
    _ = forwardFirst state[1] b2 c2 d2 block[8] 3 := by
      rw [state8, read8, rotate8]
      simp [shiftState]

theorem correction_a3_replayed (block : Vector Word 16)
    (bit : BitVec 5)
    (ready : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 9)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] := by
  let state := firstRoundPrefix Cryptopals.MD4.initial block 5
  let d2 := forwardFirst state[0] state[1] state[2] state[3] block[5] 7
  let c2 := forwardFirst state[3] d2 state[1] state[2] block[6] 11
  let b2 := forwardFirst state[2] c2 d2 state[1] block[7] 19
  let changedD2 := forwardFirst state[0] state[1] state[2] state[3]
    (block[5] + inputMask bit) 7
  let changedC2 := forwardFirst state[3] changedD2 state[1] state[2]
    (correctionWord6 block bit) 11
  let changedB2 := forwardFirst state[2] changedC2 changedD2 state[1] block[7] 19
  obtain ⟨d2Zero, c2Zero, b2Zero⟩ := ready
  have d2Change : changedD2 = d2 + stateMask bit :=
    Cryptopals.MD4C5M5Correction55.first_step_m5_increment
      state[0] state[1] state[2] state[3] block[5] bit d2Zero
  have c2Same : changedC2 = c2 :=
    repaired_c2 state[0] state[1] state[2] state[3]
      block[5] block[6] bit
  have b2Same : changedB2 = b2 := by
    change forwardFirst state[2] changedC2 changedD2 state[1] block[7] 19 =
      forwardFirst state[2] c2 d2 state[1] block[7] 19
    rw [c2Same, d2Change]
    exact Cryptopals.MD4C5M5Correction55.b2_unchanged
      state[2] c2 d2 state[1] block[7] (stateMask bit) d2Zero c2Zero
  rw [first_round_a3_output, first_round_a3_output,
    correction_prefix5, correction_word5, correction_word6,
    correction_other_word block bit ⟨7, by decide⟩ (by decide),
    correction_word8]
  change forwardFirst state[1] changedB2 changedC2 changedD2
    (block[8] - stateMask bit) 3 =
    forwardFirst state[1] b2 c2 d2 block[8] 3
  rw [b2Same, c2Same, d2Change]
  exact Cryptopals.MD4C5M5Correction55.a3_unchanged
    state[1] b2 c2 d2 block[8] (stateMask bit) d2Zero b2Zero

theorem correction_rejoins_prefix10 (block : Vector Word 16)
    (bit : BitVec 5)
    (ready : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 10 =
      firstRoundPrefix Cryptopals.MD4.initial block 10 := by
  apply guarded_prefix10_rejoins block (correction block bit) bit
  · exact (correction_prefix5 block bit).symm
  · exact correction_word5 block bit
  · simpa only [correctionWord6] using correction_word6 block bit
  · exact correction_other_word block bit ⟨7, by decide⟩ (by decide)
  · exact correction_word8 block bit
  · exact correction_word9 block bit
  · exact ready

theorem correction_d3_replayed (block : Vector Word 16)
    (bit : BitVec 5)
    (ready : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 10)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[1] :=
  congrArg (fun state : Cryptopals.MD4.State => state[1])
    (correction_rejoins_prefix10 block bit ready)

theorem correction_preserves_later_first_round (block : Vector Word 16)
    (bit : BitVec 5)
    (ready : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit)
    (count : Nat) (later : 10 ≤ count ∧ count ≤ 16) :
    firstRoundPrefix Cryptopals.MD4.initial (correction block bit) count =
      firstRoundPrefix Cryptopals.MD4.initial block count := by
  have suffix := first_round_rejoin_continues_from
    Cryptopals.MD4.initial (correction block bit) block 10 (count - 10)
    (by omega) (correction_rejoins_prefix10 block bit ready)
    (by
      intro word after
      exact correction_other_word block bit word (by omega))
  simpa [Nat.add_sub_of_le later.1] using suffix

theorem correction_c2_replayed (block : Vector Word 16)
    (bit : BitVec 5) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block bit) 7)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 7)[1] := by
  rw [first_round_c2_output, first_round_c2_output,
    correction_prefix5, correction_word5, correction_word6]
  exact repaired_c2
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[0]
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[2]
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[3]
    block[5] block[6] bit

theorem correction_replays_other_first_round_outputs
    (block : Vector Word 16) (bit : BitVec 5)
    (ready : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] bit)
    (step : Fin 16) (other : step.val ≠ 5) :
    (firstRoundPrefix Cryptopals.MD4.initial (correction block bit)
      (step.val + 1))[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block (step.val + 1))[1] := by
  by_cases early : step.val < 5
  · rw [correction_preserves_early_prefix block bit (step.val + 1) (by omega)]
  by_cases c2 : step.val = 6
  · simpa [c2] using correction_c2_replayed block bit
  by_cases b2 : step.val = 7
  · simpa [b2] using correction_b2_replayed block bit ready
  by_cases a3 : step.val = 8
  · simpa [a3] using correction_a3_replayed block bit ready
  by_cases d3 : step.val = 9
  · simpa [d3] using correction_d3_replayed block bit ready
  exact congrArg (fun state : Cryptopals.MD4.State => state[1])
    (correction_preserves_later_first_round block bit ready
      (step.val + 1) (by omega))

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

theorem correction_meets_c5_bit25 (block : Vector Word 16)
    (guards : prepared (firstRoundPrefix Cryptopals.MD4.initial block 5)
      block[5] block[6] block[7] (9 : BitVec 5))
    (bad : (secondPrefix block 3)[1].getLsbD 25 ≠
      (secondPrefix block 2)[1].getLsbD 25) :
    (secondPrefix (correction block (9 : BitVec 5)) 3)[1].getLsbD 25 =
      (secondPrefix (correction block (9 : BitVec 5)) 2)[1].getLsbD 25 := by
  have hd5 := correction_preserves_through_d5 block (9 : BitVec 5) guards
  have flip :
      (secondPrefix (correction block (9 : BitVec 5)) 3)[1].getLsbD 25 =
        !(secondPrefix block 3)[1].getLsbD 25 := by
    simpa using correction_c5_bit_flips block (9 : BitVec 5) guards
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
  have flip :
      (secondPrefix (correction block (10 : BitVec 5)) 3)[1].getLsbD 26 =
        !(secondPrefix block 3)[1].getLsbD 26 := by
    simpa using correction_c5_bit_flips block (10 : BitVec 5) guards
  rw [flip, hd5]
  cases hc : (secondPrefix block 3)[1].getLsbD 26 <;>
    cases hd : (secondPrefix block 2)[1].getLsbD 26 <;> simp_all

def fixture25 : Vector Word 16 :=
  ⟨#[0x89cd34eb, 0x782445af, 0x9e29c10f, 0x70b9b9cd,
     0x59c67ccb, 0x8f77f660, 0x330e759e, 0x5691ef55,
     0xeee161f5, 0xb038b573, 0x556ce3c8, 0x7388884a,
     0x3924fb76, 0x34c5e6de, 0x8134d14e, 0x7ca75d15], by rfl⟩

def fixture26 : Vector Word 16 :=
  ⟨#[0x7d1751b5, 0xd5082aec, 0x12e22d42, 0x8ca5452b,
     0xe922f4a2, 0xa8b78703, 0x5e6384d0, 0x18aede2e,
     0x55109a6f, 0xf793eb1b, 0x541a2943, 0x040a91d7,
     0xb3b13707, 0x533945ec, 0x652f8621, 0xe52d6022], by rfl⟩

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
theorem fixture25_requires_m6 :
    (firstRoundPrefix Cryptopals.MD4.initial fixture25 5)[1] &&&
      stateMask (9 : BitVec 5) ≠
    (firstRoundPrefix Cryptopals.MD4.initial fixture25 5)[2] &&&
      stateMask (9 : BitVec 5) := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture26_requires_m6 :
    (firstRoundPrefix Cryptopals.MD4.initial fixture26 5)[1] &&&
      stateMask (10 : BitVec 5) ≠
    (firstRoundPrefix Cryptopals.MD4.initial fixture26 5)[2] &&&
      stateMask (10 : BitVec 5) := by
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
      (⟨#[0x89cd34eb, 0x782445af, 0x9e29c10f, 0x70b9b9cd,
          0x59c67ccb, 0x8f77f860, 0x330f759e, 0x5691ef55,
          0xeee061f5, 0xb037b573, 0x556ce3c8, 0x7388884a,
          0x3924fb76, 0x34c5e6de, 0x8134d14e, 0x7ca75d15],
        by rfl⟩ : Vector Word 16) := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture26_exact_correction :
    correction fixture26 (10 : BitVec 5) =
      (⟨#[0x7d1751b5, 0xd5082aec, 0x12e22d42, 0x8ca5452b,
          0xe922f4a2, 0xa8b78b03, 0x5e6584d0, 0x18aede2e,
          0x550e9a6f, 0xf791eb1b, 0x541a2943, 0x040a91d7,
          0xb3b13707, 0x533945ec, 0x652f8621, 0xe52d6022],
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

end Cryptopals.MD4C5M6Fallback55
