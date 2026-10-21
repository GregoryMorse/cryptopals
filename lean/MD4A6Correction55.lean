import MD4NaitoThird55

set_option autoImplicit false

namespace Cryptopals.MD4A6Correction55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4StateShift55

abbrev Word := BitVec 32

/-- Naito's a6 correction changes m1, repairs c1 with m2 and b1 with m3,
    leaves m4 untouched, then repairs d2 with m5. -/
def afterM3 (block : Vector Word 16) (newM1 : Word) : Vector Word 16 :=
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨1, by decide⟩ newM1
  let repairedC1 := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨2, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 3)[1]
  forceFirstRoundStep Cryptopals.MD4.initial repairedC1
    ⟨3, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]

def repairM1ForA6 (block : Vector Word 16) (newM1 : Word) :
    Vector Word 16 :=
  forceFirstRoundStep Cryptopals.MD4.initial (afterM3 block newM1)
    ⟨5, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 6)[1]

/-- The m1 change must leave a2 unchanged at the unmodified m4 step. This
    is the exact gate the paper's extra bit condition is meant to ensure. -/
def a2Stable (block : Vector Word 16) (newM1 : Word) : Prop :=
  (firstRoundPrefix Cryptopals.MD4.initial (afterM3 block newM1) 5)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]

theorem repair_m1_restores_c1 (block : Vector Word 16) (newM1 : Word) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairM1ForA6 block newM1) 3)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 3)[1] := by
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨1, by decide⟩ newM1
  let repairedC1 := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨2, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 3)[1]
  let repairedB1 := forceFirstRoundStep Cryptopals.MD4.initial repairedC1
    ⟨3, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]
  have h5 := congrArg (fun s : Cryptopals.MD4.State => s[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      repairedB1 ⟨5, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] 3 (by decide))
  have h3 := congrArg (fun s : Cryptopals.MD4.State => s[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      repairedC1 ⟨3, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] 3 (by decide))
  have h2 := force_first_round_step_forces_output Cryptopals.MD4.initial
    changed ⟨2, by decide⟩
    (firstRoundPrefix Cryptopals.MD4.initial block 3)[1]
  exact h5.trans (h3.trans h2)

theorem repair_m1_restores_b1 (block : Vector Word 16) (newM1 : Word) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairM1ForA6 block newM1) 4)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] := by
  have h5 := congrArg (fun s : Cryptopals.MD4.State => s[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      (afterM3 block newM1) ⟨5, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] 4 (by decide))
  have h3 : (firstRoundPrefix Cryptopals.MD4.initial
      (afterM3 block newM1) 4)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] := by
    exact force_first_round_step_forces_output _ _ ⟨3, by decide⟩ _
  exact h5.trans h3

theorem repair_m1_keeps_a2 (block : Vector Word 16) (newM1 : Word)
    (stable : a2Stable block newM1) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairM1ForA6 block newM1) 5)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[1] := by
  rw [repairM1ForA6,
    force_first_round_step_preserves_prefix _ _ ⟨5, by decide⟩ _ 5 (by decide)]
  exact stable

theorem repair_m1_restores_d2 (block : Vector Word 16) (newM1 : Word) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairM1ForA6 block newM1) 6)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] := by
  exact force_first_round_step_forces_output _ _ ⟨5, by decide⟩ _

theorem repair_m1_rejoins_at_d2 (block : Vector Word 16) (newM1 : Word)
    (stable : a2Stable block newM1) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairM1ForA6 block newM1) 6 =
      firstRoundPrefix Cryptopals.MD4.initial block 6 := by
  exact first_four_rejoin _ _ _ 2
    (repair_m1_restores_c1 block newM1)
    (repair_m1_restores_b1 block newM1)
    (repair_m1_keeps_a2 block newM1 stable)
    (repair_m1_restores_d2 block newM1)

private theorem force_keeps_other (block : Vector Word 16)
    (step other : Fin 16) (target : Word) (different : step.val ≠ other.val) :
    (forceFirstRoundStep Cryptopals.MD4.initial block step target)[other.val] =
      block[other.val] := by
  unfold forceFirstRoundStep
  exact rewrite_preserves_other_word block ⟨0, by decide⟩ step _ other
    (by simpa [Cryptopals.MD4.wordIndex] using different)

theorem repair_m1_keeps_other_word (block : Vector Word 16) (newM1 : Word)
    (other : Fin 16)
    (different : other.val ≠ 1 ∧ other.val ≠ 2 ∧
      other.val ≠ 3 ∧ other.val ≠ 5) :
    (repairM1ForA6 block newM1)[other.val] = block[other.val] := by
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨1, by decide⟩ newM1
  let repairedC1 := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨2, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 3)[1]
  let repairedB1 := forceFirstRoundStep Cryptopals.MD4.initial repairedC1
    ⟨3, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]
  calc
    (repairM1ForA6 block newM1)[other.val] = repairedB1[other.val] :=
      force_keeps_other _ ⟨5, by decide⟩ other _ different.2.2.2.symm
    _ = repairedC1[other.val] :=
      force_keeps_other _ ⟨3, by decide⟩ other _ different.2.2.1.symm
    _ = changed[other.val] :=
      force_keeps_other _ ⟨2, by decide⟩ other _ different.2.1.symm
    _ = block[other.val] :=
      rewrite_preserves_other_word block ⟨0, by decide⟩
        ⟨1, by decide⟩ newM1 other
        (by simpa [Cryptopals.MD4.wordIndex] using different.1.symm)

theorem repair_m1_preserves_first_round (block : Vector Word 16)
    (newM1 : Word) (stable : a2Stable block newM1) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairM1ForA6 block newM1) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  have rejoined := repair_m1_rejoins_at_d2 block newM1 stable
  have laterWords : ∀ step : Fin 16, 6 ≤ step.val →
      (repairM1ForA6 block newM1)[step.val] = block[step.val] := by
    intro step after
    exact repair_m1_keeps_other_word block newM1 step (by omega)
  simpa using first_round_rejoin_continues_from
    Cryptopals.MD4.initial (repairM1ForA6 block newM1) block
    6 10 (by decide) rejoined laterWords

theorem repair_m1_preserves_through_b5 (block : Vector Word 16)
    (newM1 : Word) (stable : a2Stable block newM1) :
    secondPrefix (repairM1ForA6 block newM1) 4 =
      secondPrefix block 4 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 4
    (repair_m1_preserves_first_round block newM1 stable)
  intro step before
  have cases : step = 0 ∨ step = 1 ∨ step = 2 ∨ step = 3 := by omega
  rcases cases with rfl | rfl | rfl | rfl
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m1_keeps_other_word block newM1 ⟨0, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m1_keeps_other_word block newM1 ⟨4, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m1_keeps_other_word block newM1 ⟨8, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m1_keeps_other_word block newM1 ⟨12, by decide⟩ (by decide)

theorem repair_m1_preserves_through_c5 (block : Vector Word 16)
    (newM1 : Word) (stable : a2Stable block newM1) :
    secondPrefix (repairM1ForA6 block newM1) 3 =
      secondPrefix block 3 := by
  apply second_prefix_eq_of_same_first_and_words _ _ 3
    (repair_m1_preserves_first_round block newM1 stable)
  intro step before
  have cases : step = 0 ∨ step = 1 ∨ step = 2 := by omega
  rcases cases with rfl | rfl | rfl
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m1_keeps_other_word block newM1 ⟨0, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m1_keeps_other_word block newM1 ⟨4, by decide⟩ (by decide)
  · simpa [inputWord, Cryptopals.MD4.wordIndex] using
      repair_m1_keeps_other_word block newM1 ⟨8, by decide⟩ (by decide)

theorem repair_m1_uses_changed_word (block : Vector Word 16)
    (newM1 : Word) :
    inputWord (repairM1ForA6 block newM1) 1 4 = newM1 := by
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨1, by decide⟩ newM1
  let repairedC1 := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨2, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 3)[1]
  let repairedB1 := forceFirstRoundStep Cryptopals.MD4.initial repairedC1
    ⟨3, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]
  have wordEq : (repairM1ForA6 block newM1)[1] = newM1 := by
    calc
      (repairM1ForA6 block newM1)[1] = repairedB1[1] :=
        force_keeps_other _ ⟨5, by decide⟩ ⟨1, by decide⟩ _ (by decide)
      _ = repairedC1[1] :=
        force_keeps_other _ ⟨3, by decide⟩ ⟨1, by decide⟩ _ (by decide)
      _ = changed[1] :=
        force_keeps_other _ ⟨2, by decide⟩ ⟨1, by decide⟩ _ (by decide)
      _ = newM1 := by
        change (rewriteWord block ⟨0, by decide⟩
          ⟨1, by decide⟩ newM1)[1] = newM1
        simpa [inputWord, Cryptopals.MD4.wordIndex] using
          input_word_after_rewrite block ⟨0, by decide⟩
            ⟨1, by decide⟩ newM1
  simpa [inputWord, Cryptopals.MD4.wordIndex] using wordEq

def a6TargetWord (block : Vector Word 16) (target : Word) : Word :=
  let before := secondPrefix block 4
  recoverSecondWord before[0] before[1] before[2] before[3]
    target (Cryptopals.MD4.shift 1 4)

def forceA6 (block : Vector Word 16) (target : Word) : Vector Word 16 :=
  repairM1ForA6 block (a6TargetWord block target)

theorem force_a6_exact (block : Vector Word 16) (target : Word)
    (stable : a2Stable block (a6TargetWord block target)) :
    (secondPrefix (forceA6 block target) 5)[1] = target := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix (forceA6 block target) 4) 1 4
    (forceA6 block target))[1] = target
  rw [forceA6, repair_m1_preserves_through_b5 block _ stable]
  rw [second_round_step_output]
  rw [repair_m1_uses_changed_word]
  simpa [a6TargetWord] using
    force_second_word (secondPrefix block 4)[0]
      (secondPrefix block 4)[1] (secondPrefix block 4)[2]
      (secondPrefix block 4)[3] target (Cryptopals.MD4.shift 1 4)
      (md4_step_rotation_valid ⟨1, by decide⟩ ⟨4, by decide⟩)

/-- MD4 F uses its third input only where the selector bit is zero. If all
    changed third-input bits lie under set selector bits, F is unchanged. -/
theorem choose_same_of_masked_third (b c d d' mask : Word)
    (difference : d ^^^ d' = mask) (shield : b &&& mask = mask) :
    choose b c d = choose b c d' := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hd := congrArg (fun word : Word => word.getLsbD index) difference
  have hb := congrArg (fun word : Word => word.getLsbD index) shield
  simp only [BitVec.getLsbD_xor] at hd
  simp only [BitVec.getLsbD_and] at hb
  simp only [choose, BitVec.getLsbD_or, BitVec.getLsbD_and,
    BitVec.getLsbD_not]
  cases hselector : b.getLsbD index <;>
    cases hleft : c.getLsbD index <;>
    cases hold : d.getLsbD index <;>
    cases hnew : d'.getLsbD index <;>
    cases hmask : mask.getLsbD index <;> simp_all

private theorem before_m4_coordinates (block : Vector Word 16) :
    let state := firstRoundPrefix Cryptopals.MD4.initial block 4
    state[0] = (firstRoundPrefix Cryptopals.MD4.initial block 1)[1] ∧
    state[1] = (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] ∧
    state[2] = (firstRoundPrefix Cryptopals.MD4.initial block 3)[1] ∧
    state[3] = (firstRoundPrefix Cryptopals.MD4.initial block 2)[1] := by
  have expansion := first_four_expansion Cryptopals.MD4.initial block 0
  simp only [Nat.zero_add] at expansion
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

/-- The exact sufficient condition for an unchanged a2 at m4: after
    restoring c1 and b1, all d1 differences must lie under set b1 bits. -/
theorem a2_same_of_masked_d1 (left right : Vector Word 16) (mask : Word)
    (sameA1 : (firstRoundPrefix Cryptopals.MD4.initial left 1)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 1)[1])
    (sameC1 : (firstRoundPrefix Cryptopals.MD4.initial left 3)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 3)[1])
    (sameB1 : (firstRoundPrefix Cryptopals.MD4.initial left 4)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 4)[1])
    (sameM4 : left[4] = right[4])
    (d1Difference :
      (firstRoundPrefix Cryptopals.MD4.initial left 2)[1] ^^^
        (firstRoundPrefix Cryptopals.MD4.initial right 2)[1] = mask)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial right 4)[1] &&&
      mask = mask) :
    (firstRoundPrefix Cryptopals.MD4.initial left 5)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial right 5)[1] := by
  let leftState := firstRoundPrefix Cryptopals.MD4.initial left 4
  let rightState := firstRoundPrefix Cryptopals.MD4.initial right 4
  have lc := before_m4_coordinates left
  have rc := before_m4_coordinates right
  have same0 : leftState[0] = rightState[0] := by
    rw [lc.1, rc.1]
    exact sameA1
  have same1 : leftState[1] = rightState[1] := by
    rw [lc.2.1, rc.2.1]
    exact sameB1
  have same2 : leftState[2] = rightState[2] := by
    rw [lc.2.2.1, rc.2.2.1]
    exact sameC1
  have changed3 : leftState[3] ^^^ rightState[3] = mask := by
    rw [lc.2.2.2, rc.2.2.2]
    exact d1Difference
  have masked : rightState[1] &&& mask = mask := by
    rw [rc.2.1]
    exact shield
  have sameF : choose leftState[1] leftState[2] leftState[3] =
      choose rightState[1] rightState[2] rightState[3] := by
    rw [same1, same2]
    exact choose_same_of_masked_third _ _ _ _ _ changed3 masked
  have sameInput : inputWord left 0 4 = inputWord right 0 4 := by
    simpa [inputWord, Cryptopals.MD4.wordIndex] using sameM4
  change (Cryptopals.MD4.roundStep leftState 0 4 left)[1] =
    (Cryptopals.MD4.roundStep rightState 0 4 right)[1]
  rw [first_round_step_output, first_round_step_output]
  simp only [forwardFirst]
  rw [same0, sameF, sameInput]

/-- The paper's b1 shielding condition discharges the a2 premise of the
    skipped-m4 repair whenever the signed m1 update changes only that d1 bit. -/
theorem repair_m1_a2_stable_of_b1_mask (block : Vector Word 16)
    (newM1 mask : Word)
    (d1Difference :
      (firstRoundPrefix Cryptopals.MD4.initial
        (repairM1ForA6 block newM1) 2)[1] ^^^
        (firstRoundPrefix Cryptopals.MD4.initial block 2)[1] = mask)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] &&&
      mask = mask) :
    a2Stable block newM1 := by
  let corrected := repairM1ForA6 block newM1
  have sameM0 := repair_m1_keeps_other_word block newM1
    ⟨0, by decide⟩ (by decide)
  have sameA1 : (firstRoundPrefix Cryptopals.MD4.initial corrected 1)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 1)[1] := by
    have sameWord : inputWord corrected 0 0 = inputWord block 0 0 := by
      simpa [inputWord, Cryptopals.MD4.wordIndex] using sameM0
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (first_step_same_word Cryptopals.MD4.initial corrected block 0 sameWord)
  have sameM4 := repair_m1_keeps_other_word block newM1
    ⟨4, by decide⟩ (by decide)
  have a2Eq := a2_same_of_masked_d1 corrected block mask
    sameA1 (repair_m1_restores_c1 block newM1)
    (repair_m1_restores_b1 block newM1) sameM4 d1Difference shield
  have beforeM5 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      (afterM3 block newM1) ⟨5, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] 5 (by decide))
  exact beforeM5.symm.trans a2Eq

private theorem rotateLeft_xor_7 (x y : Word) :
    (x ^^^ y).rotateLeft 7 = x.rotateLeft 7 ^^^ y.rotateLeft 7 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp [BitVec.getLsbD_rotateLeft, BitVec.getLsbD_xor,
    Bool.and_xor_distrib_left]
  by_cases low : index < 7 <;> simp [low, within]

private theorem rotateLeft_onehot_7 (bit : BitVec 5) :
    (((1 : Word) <<< bit.toNat).rotateLeft 7) =
      ((1 : Word) <<< (bit + 7).toNat) := by
  decide +kernel +revert

private theorem rotateLeft_bit_7 (value : Word) (bit : BitVec 5) :
    (value.rotateLeft 7).getLsbD (bit + 7).toNat =
      value.getLsbD bit.toNat := by
  have bound : bit.toNat < 32 := bit.isLt
  have index : (bit + 7).toNat = (bit.toNat + 7) % 32 := by
    simp [BitVec.toNat_add]
  rw [index, BitVec.getLsbD_rotateLeft]
  norm_num
  by_cases low : (bit.toNat + 7) % 32 < 7
  · simp only [low, ↓reduceIte]
    have equal : 32 - 7 + (bit.toNat + 7) % 32 = bit.toNat := by omega
    rw [equal]
  · simp only [low, ↓reduceIte]
    have within : (bit.toNat + 7) % 32 < 32 := Nat.mod_lt _ (by omega)
    have equal : (bit.toNat + 7) % 32 - 7 = bit.toNat := by omega
    simp [within, equal]

def signedFirstWord (before : Cryptopals.MD4.State)
    (word : Word) (bit : BitVec 5) : Word :=
  let output := forwardFirst before[0] before[1] before[2] before[3]
    word 7
  let delta : Word := (1 : Word) <<< bit.toNat
  if output.getLsbD (bit + 7).toNat then word - delta
  else word + delta

/-- The signed update works at every rotation-seven first-round step,
    including modular wraparound; it toggles exactly the selected output bit. -/
theorem signed_first_toggles_one_bit (before : Cryptopals.MD4.State)
    (word : Word) (bit : BitVec 5) :
    forwardFirst before[0] before[1] before[2] before[3]
      (signedFirstWord before word bit) 7 =
      forwardFirst before[0] before[1] before[2] before[3]
        word 7 ^^^ ((1 : Word) <<< (bit + 7).toNat) := by
  let f := choose before[1] before[2] before[3]
  let s := before[0] + f + word
  let delta : Word := (1 : Word) <<< bit.toNat
  have selection := rotateLeft_bit_7 s bit
  have changeWord : before[0] + f +
      (if s.getLsbD bit.toNat then word - delta
        else word + delta) =
      (if s.getLsbD bit.toNat then s - delta else s + delta) := by
    split <;> simp [s, BitVec.sub_eq_add_neg, BitVec.add_assoc]
  change (before[0] + f +
      (if (s.rotateLeft 7).getLsbD (bit + 7).toNat then
        word - delta else word + delta)).rotateLeft 7 =
      s.rotateLeft 7 ^^^ ((1 : Word) <<< (bit + 7).toNat)
  rw [selection, changeWord,
    Cryptopals.MD4NaitoThird55.incremental_toggle_bit s bit,
    rotateLeft_xor_7, rotateLeft_onehot_7]

def signedM1 (block : Vector Word 16) (bit : BitVec 5) : Word :=
  let before := firstRoundPrefix Cryptopals.MD4.initial block 1
  signedFirstWord before block[1] bit

/-- The paper's conditional signed m1 update toggles precisely one d1 bit,
    including at the 32-bit wraparound. -/
theorem signed_m1_toggles_one_d1_bit (block : Vector Word 16)
    (bit : BitVec 5) :
    let before := firstRoundPrefix Cryptopals.MD4.initial block 1
    forwardFirst before[0] before[1] before[2] before[3]
      (signedM1 block bit) 7 =
      forwardFirst before[0] before[1] before[2] before[3]
        block[1] 7 ^^^ ((1 : Word) <<< (bit + 7).toNat) := by
  exact signed_first_toggles_one_bit
    (firstRoundPrefix Cryptopals.MD4.initial block 1) block[1] bit

theorem signed_repair_d1_difference (block : Vector Word 16)
    (bit : BitVec 5) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (repairM1ForA6 block (signedM1 block bit)) 2)[1] ^^^
      (firstRoundPrefix Cryptopals.MD4.initial block 2)[1] =
      ((1 : Word) <<< (bit + 7).toNat) := by
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨1, by decide⟩
    (signedM1 block bit)
  let repairedC1 := forceFirstRoundStep Cryptopals.MD4.initial changed
    ⟨2, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 3)[1]
  let repairedB1 := forceFirstRoundStep Cryptopals.MD4.initial repairedC1
    ⟨3, by decide⟩ (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]
  have h5 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      repairedB1 ⟨5, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] 2 (by decide))
  have h3 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      repairedC1 ⟨3, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] 2 (by decide))
  have h2 := congrArg (fun state : Cryptopals.MD4.State => state[1])
    (force_first_round_step_preserves_prefix Cryptopals.MD4.initial
      changed ⟨2, by decide⟩
      (firstRoundPrefix Cryptopals.MD4.initial block 3)[1] 2 (by decide))
  have repairedEq : (firstRoundPrefix Cryptopals.MD4.initial
      (repairM1ForA6 block (signedM1 block bit)) 2)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial changed 2)[1] :=
    h5.trans (h3.trans h2)
  let before := firstRoundPrefix Cryptopals.MD4.initial block 1
  have sameBefore : firstRoundPrefix Cryptopals.MD4.initial changed 1 =
      before := prefix_rewrite_preserves_before Cryptopals.MD4.initial
        block ⟨1, by decide⟩ (signedM1 block bit) 1 (by decide)
  have changedOutput : (firstRoundPrefix Cryptopals.MD4.initial changed 2)[1] =
      forwardFirst before[0] before[1] before[2] before[3]
        (signedM1 block bit) 7 := by
    change (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial changed 1) 0 1 changed)[1] = _
    rw [sameBefore, first_round_step_output]
    have hword : inputWord changed 0 1 = signedM1 block bit := by
      exact input_word_after_rewrite block ⟨0, by decide⟩
        ⟨1, by decide⟩ (signedM1 block bit)
    rw [hword]
    rfl
  have originalOutput : (firstRoundPrefix Cryptopals.MD4.initial block 2)[1] =
      forwardFirst before[0] before[1] before[2] before[3] block[1] 7 := by
    change (Cryptopals.MD4.roundStep before 0 1 block)[1] = _
    rw [first_round_step_output]
    simp [Cryptopals.MD4.shift, first_round_read]
  rw [repairedEq, changedOutput, originalOutput]
  have signedStep : forwardFirst before[0] before[1] before[2] before[3]
      (signedM1 block bit) 7 =
      forwardFirst before[0] before[1] before[2] before[3]
        block[1] 7 ^^^ ((1 : Word) <<< (bit + 7).toNat) := by
    simpa [before] using signed_m1_toggles_one_d1_bit block bit
  rw [signedStep]
  rw [BitVec.xor_comm
    (forwardFirst before[0] before[1] before[2] before[3] block[1] 7)
    ((1 : Word) <<< (bit + 7).toNat), BitVec.xor_assoc]
  simp

def naitoSignedA6Candidate (block : Vector Word 16)
    (bit : BitVec 5) : Vector Word 16 :=
  repairM1ForA6 block (signedM1 block bit)

/-- Naito's printed b1 condition is sufficient for the actual signed m1
    correction to preserve a2, the whole first-round state, and b5. No
    claim is made that modular carries toggle only the requested a6 bit. -/
theorem naito_signed_a6_preserves_b5 (block : Vector Word 16)
    (bit : BitVec 5)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 4)[1].getLsbD
      (bit + 7).toNat = true) :
    a2Stable block (signedM1 block bit) ∧
    firstRoundPrefix Cryptopals.MD4.initial
      (naitoSignedA6Candidate block bit) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 ∧
    secondPrefix (naitoSignedA6Candidate block bit) 4 =
      secondPrefix block 4 := by
  have shieldMask :
      (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] &&&
        ((1 : Word) <<< (bit + 7).toNat) =
        ((1 : Word) <<< (bit + 7).toNat) := by
    change (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] &&&
      BitVec.twoPow 32 (bit + 7).toNat =
        BitVec.twoPow 32 (bit + 7).toNat
    have h := BitVec.and_twoPow
      (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]
      (bit + 7).toNat
    simp only [shield, ↓reduceIte] at h
    exact h
  have stable := repair_m1_a2_stable_of_b1_mask block
    (signedM1 block bit) ((1 : Word) <<< (bit + 7).toNat)
    (signed_repair_d1_difference block bit) shieldMask
  exact ⟨stable,
    repair_m1_preserves_first_round block (signedM1 block bit) stable,
    repair_m1_preserves_through_b5 block (signedM1 block bit) stable⟩

theorem naito_signed_a6_preserves_c5 (block : Vector Word 16)
    (bit : BitVec 5)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 4)[1].getLsbD
      (bit + 7).toNat = true) :
    secondPrefix (naitoSignedA6Candidate block bit) 3 =
      secondPrefix block 3 := by
  exact repair_m1_preserves_through_c5 block (signedM1 block bit)
    (naito_signed_a6_preserves_b5 block bit shield).1

theorem naito_signed_a6_output (block : Vector Word 16)
    (bit : BitVec 5)
    (shield : (firstRoundPrefix Cryptopals.MD4.initial block 4)[1].getLsbD
      (bit + 7).toNat = true) :
    (secondPrefix (naitoSignedA6Candidate block bit) 5)[1] =
      forwardSecond (secondPrefix block 4)[0] (secondPrefix block 4)[1]
        (secondPrefix block 4)[2] (secondPrefix block 4)[3]
        (signedM1 block bit) 3 := by
  have preserved := (naito_signed_a6_preserves_b5 block bit shield).2.2
  change (Cryptopals.MD4.roundStep
    (secondPrefix (naitoSignedA6Candidate block bit) 4) 1 4
    (naitoSignedA6Candidate block bit))[1] = _
  rw [preserved, second_round_step_output]
  rw [show inputWord (naitoSignedA6Candidate block bit) 1 4 =
      signedM1 block bit from repair_m1_uses_changed_word block _]
  rfl

end Cryptopals.MD4A6Correction55
