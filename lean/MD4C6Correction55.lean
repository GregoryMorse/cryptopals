import MD4SkippedRepair55

set_option autoImplicit false

namespace Cryptopals.MD4C6Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4SkippedRepair55
open Cryptopals.MD4StateShift55

abbrev Word := BitVec 32

/-- The first two Naito c6 bit corrections change m9, restore c3/b3
    through m10/m11, leave m12/a4 unchanged, then restore d4 with m13. -/
def repairM9ForC6 (block : Vector Word 16) (newM9 : Word) :
    Vector Word 16 :=
  repairSkipped block ⟨9, by decide⟩ newM9

def a4Stable (block : Vector Word 16) (newM9 : Word) : Prop :=
  skippedStable block ⟨9, by decide⟩ newM9

theorem repair_m9_restores_first_round (block : Vector Word 16)
    (newM9 : Word) (stable : a4Stable block newM9) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairM9ForC6 block newM9) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 :=
  preserves_first_round block ⟨9, by decide⟩ newM9 stable

theorem repair_m9_keeps_other_word (block : Vector Word 16)
    (newM9 : Word) (other : Fin 16)
    (different : other.val ≠ 9 ∧ other.val ≠ 10 ∧
      other.val ≠ 11 ∧ other.val ≠ 13) :
    (repairM9ForC6 block newM9)[other.val] = block[other.val] := by
  exact keeps_other_word block ⟨9, by decide⟩ newM9 other (by simpa using different)

theorem repair_m9_preserves_through_d6 (block : Vector Word 16)
    (newM9 : Word) (stable : a4Stable block newM9) :
    secondPrefix (repairM9ForC6 block newM9) 6 =
      secondPrefix block 6 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 6
    (repair_m9_restores_first_round block newM9 stable)
  intro step before
  have cases : step = 0 ∨ step = 1 ∨ step = 2 ∨
      step = 3 ∨ step = 4 ∨ step = 5 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m9_keeps_other_word block newM9 ⟨0, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m9_keeps_other_word block newM9 ⟨4, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m9_keeps_other_word block newM9 ⟨8, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m9_keeps_other_word block newM9 ⟨12, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m9_keeps_other_word block newM9 ⟨1, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m9_keeps_other_word block newM9 ⟨5, by decide⟩ (by decide)

/-- The m9 repair also leaves the earlier c5 path untouched, including d5
    which is no longer visible in the state after d6. -/
theorem repair_m9_preserves_through_c5 (block : Vector Word 16)
    (newM9 : Word) (stable : a4Stable block newM9) :
    secondPrefix (repairM9ForC6 block newM9) 3 =
      secondPrefix block 3 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 3
    (repair_m9_restores_first_round block newM9 stable)
  intro step before
  have cases : step = 0 ∨ step = 1 ∨ step = 2 := by omega
  rcases cases with rfl | rfl | rfl
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m9_keeps_other_word block newM9 ⟨0, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m9_keeps_other_word block newM9 ⟨4, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m9_keeps_other_word block newM9 ⟨8, by decide⟩ (by decide)

theorem repair_m9_uses_changed_word (block : Vector Word 16)
    (newM9 : Word) :
    inputWord (repairM9ForC6 block newM9) 1 6 = newM9 := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, repairM9ForC6] using
    uses_changed_word block ⟨9, by decide⟩ newM9

def c6TargetWord (block : Vector Word 16) (target : Word) : Word :=
  let before := secondPrefix block 6
  recoverSecondWord before[0] before[1] before[2] before[3]
    target (Cryptopals.MD4.shift 1 6)

def forceC6 (block : Vector Word 16) (target : Word) :
    Vector Word 16 :=
  repairM9ForC6 block (c6TargetWord block target)

theorem force_c6_exact (block : Vector Word 16) (target : Word)
    (stable : a4Stable block (c6TargetWord block target)) :
    (secondPrefix (forceC6 block target) 7)[1] = target := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix (forceC6 block target) 6) 1 6
    (forceC6 block target))[1] = target
  rw [forceC6, repair_m9_preserves_through_d6 block _ stable]
  rw [second_round_step_output]
  rw [repair_m9_uses_changed_word]
  simpa [c6TargetWord] using
    force_second_word (secondPrefix block 6)[0]
      (secondPrefix block 6)[1] (secondPrefix block 6)[2]
      (secondPrefix block 6)[3] target (Cryptopals.MD4.shift 1 6)
      (md4_step_rotation_valid ⟨1, by decide⟩ ⟨6, by decide⟩)

private theorem before_m12_coordinates (block : Vector Word 16) :
    let state := firstRoundPrefix Cryptopals.MD4.initial block 12
    state[0] = (firstRoundPrefix Cryptopals.MD4.initial block 9)[1] ∧
    state[1] = (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] ∧
    state[2] = (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] ∧
    state[3] = (firstRoundPrefix Cryptopals.MD4.initial block 10)[1] := by
  have expansion := first_four_expansion Cryptopals.MD4.initial block 8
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

/-- At the untouched m12/a4 step, set b3 selector bits mask any
    corresponding d3 difference. -/
theorem a4_same_of_masked_d3 (left right : Vector Word 16) (mask : Word)
    (sameA3 : (firstRoundPrefix Cryptopals.MD4.initial left 9)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 9)[1])
    (sameC3 : (firstRoundPrefix Cryptopals.MD4.initial left 11)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 11)[1])
    (sameB3 : (firstRoundPrefix Cryptopals.MD4.initial left 12)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 12)[1])
    (sameM12 : left[12] = right[12])
    (d3Difference :
      (firstRoundPrefix Cryptopals.MD4.initial left 10)[1] ^^^
        (firstRoundPrefix Cryptopals.MD4.initial right 10)[1] = mask)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial right 12)[1] &&&
      mask = mask) :
    (firstRoundPrefix Cryptopals.MD4.initial left 13)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 13)[1] := by
  let leftState := firstRoundPrefix Cryptopals.MD4.initial left 12
  let rightState := firstRoundPrefix Cryptopals.MD4.initial right 12
  have lc := before_m12_coordinates left
  have rc := before_m12_coordinates right
  have same0 : leftState[0] = rightState[0] := by
    rw [lc.1, rc.1]
    exact sameA3
  have same1 : leftState[1] = rightState[1] := by
    rw [lc.2.1, rc.2.1]
    exact sameB3
  have same2 : leftState[2] = rightState[2] := by
    rw [lc.2.2.1, rc.2.2.1]
    exact sameC3
  have changed3 : leftState[3] ^^^ rightState[3] = mask := by
    rw [lc.2.2.2, rc.2.2.2]
    exact d3Difference
  have masked : rightState[1] &&& mask = mask := by
    rw [rc.2.1]
    exact shield
  have sameF : choose leftState[1] leftState[2] leftState[3] =
      choose rightState[1] rightState[2] rightState[3] := by
    rw [same1, same2]
    exact Cryptopals.MD4A6Correction55.choose_same_of_masked_third
      _ _ _ _ _ changed3 masked
  have sameInput : inputWord left 0 12 = inputWord right 0 12 := by
    simpa [inputWord, Cryptopals.MD4.wordIndex] using sameM12
  change (Cryptopals.MD4.roundStep leftState 0 12 left)[1] =
    (Cryptopals.MD4.roundStep rightState 0 12 right)[1]
  rw [first_round_step_output, first_round_step_output]
  simp only [forwardFirst]
  rw [same0, sameF, sameInput]

theorem repair_m9_a4_stable_of_b3_mask (block : Vector Word 16)
    (newM9 mask : Word)
    (d3Difference :
      (firstRoundPrefix Cryptopals.MD4.initial
        (repairM9ForC6 block newM9) 10)[1] ^^^
        (firstRoundPrefix Cryptopals.MD4.initial block 10)[1] = mask)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
      mask = mask) :
    a4Stable block newM9 := by
  let corrected := repairM9ForC6 block newM9
  have sameA3 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (preserves_prior block ⟨9, by decide⟩ newM9 9 (by decide))
  have sameC3 := restores_first block ⟨9, by decide⟩ newM9
  have sameB3 := restores_second block ⟨9, by decide⟩ newM9
  have sameM12 := repair_m9_keeps_other_word block newM9
    ⟨12, by decide⟩ (by decide)
  have a4Eq := a4_same_of_masked_d3 corrected block mask
    sameA3 sameC3 sameB3 sameM12 d3Difference shield
  have beforeM13 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      (afterSecond block ⟨9, by decide⟩ newM9) ⟨13, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1]
      13 (by decide))
  exact beforeM13.symm.trans a4Eq

def signedM9 (block : Vector Word 16) (bit : BitVec 5) : Word :=
  Cryptopals.MD4A6Correction55.signedFirstWord
    (firstRoundPrefix Cryptopals.MD4.initial block 9)
    block[9] bit

theorem signed_repair_d3_difference (block : Vector Word 16)
    (bit : BitVec 5) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairM9ForC6 block (signedM9 block bit)) 10)[1] ^^^
      (firstRoundPrefix Cryptopals.MD4.initial block 10)[1] =
      ((1 : Word) <<< (bit + 7).toNat) := by
  let changed := rewriteWord block ⟨0, by decide⟩
    ⟨9, by decide⟩ (signedM9 block bit)
  let first := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨10, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
  let second := forceFirstRoundStep Cryptopals.MD4.initial first
    ⟨11, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
  have h13 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      second ⟨13, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1]
      10 (by decide))
  have h11 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      first ⟨11, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]
      10 (by decide))
  have h10 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      changed ⟨10, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
      10 (by decide))
  have repairedEq : (firstRoundPrefix Cryptopals.MD4.initial
      (repairM9ForC6 block (signedM9 block bit)) 10)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial changed 10)[1] :=
    h13.trans (h11.trans h10)
  let before := firstRoundPrefix Cryptopals.MD4.initial block 9
  have sameBefore : firstRoundPrefix Cryptopals.MD4.initial changed 9 =
      before := prefix_rewrite_preserves_before Cryptopals.MD4.initial
        block ⟨9, by decide⟩ (signedM9 block bit) 9 (by decide)
  have changedOutput : (firstRoundPrefix Cryptopals.MD4.initial changed 10)[1] =
      forwardFirst before[0] before[1] before[2] before[3]
        (signedM9 block bit) 7 := by
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial changed 9) 0 9 changed)[1] = _
    rw [sameBefore, first_round_step_output]
    have hword : inputWord changed 0 9 = signedM9 block bit :=
      input_word_after_rewrite block ⟨0, by decide⟩
        ⟨9, by decide⟩ (signedM9 block bit)
    rw [hword]
    rfl
  have originalOutput : (firstRoundPrefix Cryptopals.MD4.initial block 10)[1] =
      forwardFirst before[0] before[1] before[2] before[3] block[9] 7 := by
    change (Cryptopals.MD4.roundStep before 0 9 block)[1] = _
    rw [first_round_step_output]
    simp [Cryptopals.MD4.shift, first_round_read]
  rw [repairedEq, changedOutput, originalOutput]
  have signedStep : forwardFirst before[0] before[1] before[2] before[3]
      (signedM9 block bit) 7 =
      forwardFirst before[0] before[1] before[2] before[3]
        block[9] 7 ^^^ ((1 : Word) <<< (bit + 7).toNat) := by
    simpa [signedM9, before] using
      Cryptopals.MD4A6Correction55.signed_first_toggles_one_bit
        before block[9] bit
  rw [signedStep]
  rw [BitVec.xor_comm
    (forwardFirst before[0] before[1] before[2] before[3] block[9] 7)
    ((1 : Word) <<< (bit + 7).toNat), BitVec.xor_assoc]
  simp

def naitoSignedC6Candidate (block : Vector Word 16)
    (bit : BitVec 5) : Vector Word 16 :=
  repairM9ForC6 block (signedM9 block bit)

theorem naito_signed_c6_preserves_d6 (block : Vector Word 16)
    (bit : BitVec 5)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
      ((1 : Word) <<< (bit + 7).toNat) =
        ((1 : Word) <<< (bit + 7).toNat)) :
    a4Stable block (signedM9 block bit) ∧
    firstRoundPrefix Cryptopals.MD4.initial
      (naitoSignedC6Candidate block bit) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 ∧
    secondPrefix (naitoSignedC6Candidate block bit) 6 =
      secondPrefix block 6 := by
  have stable := repair_m9_a4_stable_of_b3_mask block
    (signedM9 block bit) ((1 : Word) <<< (bit + 7).toNat)
    (signed_repair_d3_difference block bit) shield
  exact ⟨stable,
    repair_m9_restores_first_round block (signedM9 block bit) stable,
    repair_m9_preserves_through_d6 block (signedM9 block bit) stable⟩

theorem naito_signed_c6_preserves_c5 (block : Vector Word 16)
    (bit : BitVec 5)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
      ((1 : Word) <<< (bit + 7).toNat) =
        ((1 : Word) <<< (bit + 7).toNat)) :
    secondPrefix (naitoSignedC6Candidate block bit) 3 =
      secondPrefix block 3 := by
  exact repair_m9_preserves_through_c5 block (signedM9 block bit)
    (naito_signed_c6_preserves_d6 block bit shield).1

theorem naito_signed_c6_output (block : Vector Word 16)
    (bit : BitVec 5)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] &&&
      ((1 : Word) <<< (bit + 7).toNat) =
        ((1 : Word) <<< (bit + 7).toNat)) :
    (secondPrefix (naitoSignedC6Candidate block bit) 7)[1] =
      forwardSecond (secondPrefix block 6)[0] (secondPrefix block 6)[1]
        (secondPrefix block 6)[2] (secondPrefix block 6)[3]
        (signedM9 block bit) 9 := by
  have preserved := (naito_signed_c6_preserves_d6 block bit shield).2.2
  change (Cryptopals.MD4.roundStep
    (secondPrefix (naitoSignedC6Candidate block bit) 6) 1 6
    (naitoSignedC6Candidate block bit))[1] = _
  rw [preserved, second_round_step_output]
  rw [show inputWord (naitoSignedC6Candidate block bit) 1 6 =
      signedM9 block bit from repair_m9_uses_changed_word block _]
  rfl

end Cryptopals.MD4C6Correction55
