import MD4SkippedRepair55

set_option autoImplicit false

namespace Cryptopals.MD4D6Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4SkippedRepair55
open Cryptopals.MD4StateShift55

abbrev Word := BitVec 32

/-- Naito's d6 correction changes m5, repairs c2 and b2 with m6/m7,
    leaves the a3 word m8 untouched, and restores d3 with m9. -/
def repairM5ForD6 (block : Vector Word 16) (newM5 : Word) :
    Vector Word 16 :=
  repairSkipped block ⟨5, by decide⟩ newM5

def a3Stable (block : Vector Word 16) (newM5 : Word) : Prop :=
  skippedStable block ⟨5, by decide⟩ newM5

theorem repair_m5_restores_first_round (block : Vector Word 16)
    (newM5 : Word) (stable : a3Stable block newM5) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairM5ForD6 block newM5) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 :=
  preserves_first_round block ⟨5, by decide⟩ newM5 stable

theorem repair_m5_keeps_other_word (block : Vector Word 16)
    (newM5 : Word) (other : Fin 16)
    (different : other.val ≠ 5 ∧ other.val ≠ 6 ∧
      other.val ≠ 7 ∧ other.val ≠ 9) :
    (repairM5ForD6 block newM5)[other.val] = block[other.val] := by
  exact keeps_other_word block ⟨5, by decide⟩ newM5 other (by simpa using different)

theorem repair_m5_preserves_through_a6 (block : Vector Word 16)
    (newM5 : Word) (stable : a3Stable block newM5) :
    secondPrefix (repairM5ForD6 block newM5) 5 =
      secondPrefix block 5 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 5
    (repair_m5_restores_first_round block newM5 stable)
  intro step before
  have cases : step = 0 ∨ step = 1 ∨ step = 2 ∨
      step = 3 ∨ step = 4 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m5_keeps_other_word block newM5 ⟨0, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m5_keeps_other_word block newM5 ⟨4, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m5_keeps_other_word block newM5 ⟨8, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m5_keeps_other_word block newM5 ⟨12, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m5_keeps_other_word block newM5 ⟨1, by decide⟩ (by decide)

theorem repair_m5_preserves_through_c5 (block : Vector Word 16)
    (newM5 : Word) (stable : a3Stable block newM5) :
    secondPrefix (repairM5ForD6 block newM5) 3 =
      secondPrefix block 3 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 3
    (repair_m5_restores_first_round block newM5 stable)
  intro step before
  have cases : step = 0 ∨ step = 1 ∨ step = 2 := by omega
  rcases cases with rfl | rfl | rfl
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m5_keeps_other_word block newM5 ⟨0, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m5_keeps_other_word block newM5 ⟨4, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m5_keeps_other_word block newM5 ⟨8, by decide⟩ (by decide)

theorem repair_m5_uses_changed_word (block : Vector Word 16)
    (newM5 : Word) :
    inputWord (repairM5ForD6 block newM5) 1 5 = newM5 := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, repairM5ForD6] using
    uses_changed_word block ⟨5, by decide⟩ newM5

def d6TargetWord (block : Vector Word 16) (target : Word) : Word :=
  let before := secondPrefix block 5
  recoverSecondWord before[0] before[1] before[2] before[3]
    target (Cryptopals.MD4.shift 1 5)

def forceD6 (block : Vector Word 16) (target : Word) :
    Vector Word 16 :=
  repairM5ForD6 block (d6TargetWord block target)

theorem force_d6_exact (block : Vector Word 16) (target : Word)
    (stable : a3Stable block (d6TargetWord block target)) :
    (secondPrefix (forceD6 block target) 6)[1] = target := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix (forceD6 block target) 5) 1 5
    (forceD6 block target))[1] = target
  rw [forceD6, repair_m5_preserves_through_a6 block _ stable]
  rw [second_round_step_output]
  rw [repair_m5_uses_changed_word]
  simpa [d6TargetWord] using
    force_second_word (secondPrefix block 5)[0]
      (secondPrefix block 5)[1] (secondPrefix block 5)[2]
      (secondPrefix block 5)[3] target (Cryptopals.MD4.shift 1 5)
      (md4_step_rotation_valid ⟨1, by decide⟩ ⟨5, by decide⟩)

private theorem before_m8_coordinates (block : Vector Word 16) :
    let state := firstRoundPrefix Cryptopals.MD4.initial block 8
    state[0] = (firstRoundPrefix Cryptopals.MD4.initial block 5)[1] ∧
    state[1] = (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] ∧
    state[2] = (firstRoundPrefix Cryptopals.MD4.initial block 7)[1] ∧
    state[3] = (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] := by
  have expansion := first_four_expansion Cryptopals.MD4.initial block 4
  constructor
  · simpa [shiftState] using congrArg
      (fun state : Cryptopals.MD4.State => state[0]) expansion
  constructor
  · rfl
  constructor
  · simpa [shiftState] using congrArg
      (fun state : Cryptopals.MD4.State => state[2]) expansion
  · simpa [shiftState] using congrArg
      (fun state : Cryptopals.MD4.State => state[3]) expansion

/-- The unchanged m8/a3 step ignores a difference in d2 that lies under
    set b2 selector bits. This is the paper's d6 shielding condition. -/
theorem a3_same_of_masked_d2 (left right : Vector Word 16) (mask : Word)
    (sameA2 : (firstRoundPrefix Cryptopals.MD4.initial left 5)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 5)[1])
    (sameC2 : (firstRoundPrefix Cryptopals.MD4.initial left 7)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 7)[1])
    (sameB2 : (firstRoundPrefix Cryptopals.MD4.initial left 8)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 8)[1])
    (sameM8 : left[8] = right[8])
    (d2Difference :
      (firstRoundPrefix Cryptopals.MD4.initial left 6)[1] ^^^
        (firstRoundPrefix Cryptopals.MD4.initial right 6)[1] = mask)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial right 8)[1] &&&
      mask = mask) :
    (firstRoundPrefix Cryptopals.MD4.initial left 9)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 9)[1] := by
  let leftState := firstRoundPrefix Cryptopals.MD4.initial left 8
  let rightState := firstRoundPrefix Cryptopals.MD4.initial right 8
  have lc := before_m8_coordinates left
  have rc := before_m8_coordinates right
  have same0 : leftState[0] = rightState[0] := by
    rw [lc.1, rc.1]
    exact sameA2
  have same1 : leftState[1] = rightState[1] := by
    rw [lc.2.1, rc.2.1]
    exact sameB2
  have same2 : leftState[2] = rightState[2] := by
    rw [lc.2.2.1, rc.2.2.1]
    exact sameC2
  have changed3 : leftState[3] ^^^ rightState[3] = mask := by
    rw [lc.2.2.2, rc.2.2.2]
    exact d2Difference
  have masked : rightState[1] &&& mask = mask := by
    rw [rc.2.1]
    exact shield
  have sameF : choose leftState[1] leftState[2] leftState[3] =
      choose rightState[1] rightState[2] rightState[3] := by
    rw [same1, same2]
    exact Cryptopals.MD4A6Correction55.choose_same_of_masked_third
      _ _ _ _ _ changed3 masked
  have sameInput : inputWord left 0 8 = inputWord right 0 8 := by
    simpa [inputWord, Cryptopals.MD4.wordIndex] using sameM8
  change (Cryptopals.MD4.roundStep leftState 0 8 left)[1] =
    (Cryptopals.MD4.roundStep rightState 0 8 right)[1]
  rw [first_round_step_output, first_round_step_output]
  simp only [forwardFirst]
  rw [same0, sameF, sameInput]

theorem repair_m5_a3_stable_of_b2_mask (block : Vector Word 16)
    (newM5 mask : Word)
    (d2Difference :
      (firstRoundPrefix Cryptopals.MD4.initial
        (repairM5ForD6 block newM5) 6)[1] ^^^
        (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] = mask)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] &&&
      mask = mask) :
    a3Stable block newM5 := by
  let corrected := repairM5ForD6 block newM5
  have sameA2 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (preserves_prior block ⟨5, by decide⟩ newM5 5 (by decide))
  have sameC2 := restores_first block ⟨5, by decide⟩ newM5
  have sameB2 := restores_second block ⟨5, by decide⟩ newM5
  have sameM8 := repair_m5_keeps_other_word block newM5
    ⟨8, by decide⟩ (by decide)
  have a3Eq := a3_same_of_masked_d2 corrected block mask
    sameA2 sameC2 sameB2 sameM8 d2Difference shield
  have beforeM9 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      (afterSecond block ⟨5, by decide⟩ newM5) ⟨9, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[1]
      9 (by decide))
  exact beforeM9.symm.trans a3Eq

def signedM5 (block : Vector Word 16) : Word :=
  Cryptopals.MD4A6Correction55.signedFirstWord
    (firstRoundPrefix Cryptopals.MD4.initial block 5)
    block[5] (23 : BitVec 5)

/-- A signed m5 ±2^23 changes d2 at exactly bit 30, with no carry
    assumption. The compensation words m6/m7/m9 do not affect d2. -/
theorem signed_repair_d2_difference (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairM5ForD6 block (signedM5 block)) 6)[1] ^^^
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] =
      ((1 : Word) <<< 30) := by
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨5, by decide⟩ (signedM5 block)
  let first := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨6, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 7)[1]
  let second := forceFirstRoundStep Cryptopals.MD4.initial first
    ⟨7, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 8)[1]
  have h9 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      second ⟨9, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[1]
      6 (by decide))
  have h7 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      first ⟨7, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1]
      6 (by decide))
  have h6 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      changed ⟨6, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 7)[1]
      6 (by decide))
  have repairedEq : (firstRoundPrefix Cryptopals.MD4.initial
      (repairM5ForD6 block (signedM5 block)) 6)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial changed 6)[1] :=
    h9.trans (h7.trans h6)
  let before := firstRoundPrefix Cryptopals.MD4.initial block 5
  have sameBefore : firstRoundPrefix Cryptopals.MD4.initial changed 5 =
      before := prefix_rewrite_preserves_before Cryptopals.MD4.initial
        block ⟨5, by decide⟩ (signedM5 block) 5 (by decide)
  have changedOutput : (firstRoundPrefix Cryptopals.MD4.initial changed 6)[1] =
      forwardFirst before[0] before[1] before[2] before[3]
        (signedM5 block) 7 := by
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial changed 5) 0 5 changed)[1] = _
    rw [sameBefore, first_round_step_output]
    have hword : inputWord changed 0 5 = signedM5 block :=
      input_word_after_rewrite block ⟨0, by decide⟩
        ⟨5, by decide⟩ (signedM5 block)
    rw [hword]
    rfl
  have originalOutput : (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] =
      forwardFirst before[0] before[1] before[2] before[3] block[5] 7 := by
    change (Cryptopals.MD4.roundStep before 0 5 block)[1] = _
    rw [first_round_step_output]
    simp [Cryptopals.MD4.shift, first_round_read]
  rw [repairedEq, changedOutput, originalOutput]
  have signedStep : forwardFirst before[0] before[1] before[2] before[3]
      (signedM5 block) 7 =
      forwardFirst before[0] before[1] before[2] before[3]
        block[5] 7 ^^^ ((1 : Word) <<< 30) := by
    simpa [signedM5, before] using
      Cryptopals.MD4A6Correction55.signed_first_toggles_one_bit
        before block[5] (23 : BitVec 5)
  rw [signedStep]
  rw [BitVec.xor_comm
    (forwardFirst before[0] before[1] before[2] before[3] block[5] 7)
    ((1 : Word) <<< 30), BitVec.xor_assoc]
  simp

def naitoSignedD6Candidate (block : Vector Word 16) :
    Vector Word 16 :=
  repairM5ForD6 block (signedM5 block)

theorem naito_signed_d6_preserves_a6 (block : Vector Word 16)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 8)[1].getLsbD
      30 = true) :
    a3Stable block (signedM5 block) ∧
    firstRoundPrefix Cryptopals.MD4.initial
      (naitoSignedD6Candidate block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 ∧
    secondPrefix (naitoSignedD6Candidate block) 5 =
      secondPrefix block 5 := by
  have shieldMask :
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] &&&
        ((1 : Word) <<< 30) = ((1 : Word) <<< 30) := by
    change (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] &&&
      BitVec.twoPow 32 30 = BitVec.twoPow 32 30
    have h := BitVec.and_twoPow
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] 30
    simp only [shield, ↓reduceIte] at h
    exact h
  have stable := repair_m5_a3_stable_of_b2_mask block
    (signedM5 block) ((1 : Word) <<< 30)
    (signed_repair_d2_difference block) shieldMask
  exact ⟨stable,
    repair_m5_restores_first_round block (signedM5 block) stable,
    repair_m5_preserves_through_a6 block (signedM5 block) stable⟩

theorem naito_signed_d6_preserves_c5 (block : Vector Word 16)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 8)[1].getLsbD
      30 = true) :
    secondPrefix (naitoSignedD6Candidate block) 3 =
      secondPrefix block 3 := by
  exact repair_m5_preserves_through_c5 block (signedM5 block)
    (naito_signed_d6_preserves_a6 block shield).1

theorem naito_signed_d6_output (block : Vector Word 16)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 8)[1].getLsbD
      30 = true) :
    (secondPrefix (naitoSignedD6Candidate block) 6)[1] =
      forwardSecond (secondPrefix block 5)[0] (secondPrefix block 5)[1]
        (secondPrefix block 5)[2] (secondPrefix block 5)[3]
        (signedM5 block) 5 := by
  have preserved := (naito_signed_d6_preserves_a6 block shield).2.2
  change (Cryptopals.MD4.roundStep
    (secondPrefix (naitoSignedD6Candidate block) 5) 1 5
    (naitoSignedD6Candidate block))[1] = _
  rw [preserved, second_round_step_output]
  rw [show inputWord (naitoSignedD6Candidate block) 1 5 =
      signedM5 block from repair_m5_uses_changed_word block _]
  rfl

end Cryptopals.MD4D6Correction55
