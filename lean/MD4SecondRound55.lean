import MD4GeneralRepair55

set_option autoImplicit false

namespace Cryptopals.MD4SecondRound55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4GeneralRepair55
abbrev Word := BitVec 32

/-- A round step is determined by its input state and selected message word. -/
theorem round_step_same_word (state : Cryptopals.MD4.State)
    (left right : Vector Word 16) (round step : Nat)
    (same : inputWord left round step = inputWord right round step) :
    Cryptopals.MD4.roundStep state round step left =
      Cryptopals.MD4.roundStep state round step right := by
  unfold inputWord at same
  unfold Cryptopals.MD4.roundStep
  rw [same]

def a5TargetWord (block : Vector Word 16) (target : Word) : Word :=
  let first := firstRoundPrefix Cryptopals.MD4.initial block 16
  recoverSecondWord first[0] first[1] first[2] first[3]
    target (Cryptopals.MD4.shift 1 0)

/-- Target a5 exactly by solving m0 backward, then repair m1..m4. -/
def forceA5 (block : Vector Word 16) (target : Word) : Vector Word 16 :=
  modifyAndRepair Cryptopals.MD4.initial block ⟨0, by decide⟩
    (a5TargetWord block target)

theorem force_a5_preserves_first_round (block : Vector Word 16)
    (target : Word) :
    firstRoundPrefix Cryptopals.MD4.initial (forceA5 block target) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  exact modify_and_repair_preserves_later_first_round
    Cryptopals.MD4.initial block ⟨0, by decide⟩
    (a5TargetWord block target) 16 (by decide)

theorem force_a5_uses_target_word (block : Vector Word 16)
    (target : Word) :
    inputWord (forceA5 block target) 1 0 = a5TargetWord block target := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, forceA5] using
    modify_and_repair_keeps_changed_word Cryptopals.MD4.initial
      block ⟨0, by decide⟩ (a5TargetWord block target)

/-- The real MD4 round-two step reaches the requested 32-bit a5 value
    while its complete first-round input state remains unchanged. -/
theorem force_a5_exact (block : Vector Word 16) (target : Word) :
    (Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial (forceA5 block target) 16)
      1 0 (forceA5 block target))[1] = target := by
  rw [force_a5_preserves_first_round]
  rw [second_round_step_output, force_a5_uses_target_word]
  exact force_second_word _ _ _ _ target (Cryptopals.MD4.shift 1 0)
    (md4_step_rotation_valid ⟨1, by decide⟩ ⟨0, by decide⟩)

def secondPrefix (block : Vector Word 16) : Nat → Cryptopals.MD4.State
  | 0 => firstRoundPrefix Cryptopals.MD4.initial block 16
  | steps + 1 => Cryptopals.MD4.roundStep
      (secondPrefix block steps) 1 steps block

/-- Any two blocks with the same final first-round state and the same words
    read by the first `count` second-round steps have identical prefix states.
    In particular this applies to Naito's m11/m15 free-bit candidates through
    b5, since those first four second-round steps read m0, m4, m8 and m12. -/
theorem second_prefix_eq_of_same_first_and_words
    (left right : Vector Word 16) (count : Nat)
    (sameFirst : firstRoundPrefix Cryptopals.MD4.initial left 16 =
      firstRoundPrefix Cryptopals.MD4.initial right 16)
    (sameWords : ∀ step, step < count →
      inputWord left 1 step = inputWord right 1 step) :
    secondPrefix left count = secondPrefix right count := by
  induction count with
  | zero => simpa [secondPrefix] using sameFirst
  | succ count ih =>
      have previous := ih (fun step before =>
        sameWords step (Nat.lt_succ_of_lt before))
      change Cryptopals.MD4.roundStep (secondPrefix left count) 1 count left =
        Cryptopals.MD4.roundStep (secondPrefix right count) 1 count right
      rw [previous]
      exact round_step_same_word _ _ _ 1 count
        (sameWords count (Nat.lt_succ_self count))

def d5TargetWord (block : Vector Word 16) (target : Word) : Word :=
  let before := secondPrefix block 1
  recoverSecondWord before[0] before[1] before[2] before[3]
    target (Cryptopals.MD4.shift 1 1)

/-- The second-round d5 step consumes m4. Repair m5..m8 afterwards. -/
def forceD5 (block : Vector Word 16) (target : Word) : Vector Word 16 :=
  modifyAndRepair Cryptopals.MD4.initial block ⟨4, by decide⟩
    (d5TargetWord block target)

theorem force_d5_preserves_first_round (block : Vector Word 16)
    (target : Word) :
    firstRoundPrefix Cryptopals.MD4.initial (forceD5 block target) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  exact modify_and_repair_preserves_later_first_round
    Cryptopals.MD4.initial block ⟨4, by decide⟩
    (d5TargetWord block target) 16 (by decide)

theorem force_d5_keeps_m0 (block : Vector Word 16) (target : Word) :
    inputWord (forceD5 block target) 1 0 = inputWord block 1 0 := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, forceD5] using
    modify_and_repair_keeps_earlier_word Cryptopals.MD4.initial
      block ⟨4, by decide⟩ (d5TargetWord block target)
      ⟨0, by decide⟩ (by decide)

theorem force_d5_preserves_a5 (block : Vector Word 16)
    (target : Word) :
    secondPrefix (forceD5 block target) 1 = secondPrefix block 1 := by
  change Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (forceD5 block target) 16)
    1 0 (forceD5 block target) =
    Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 16) 1 0 block
  rw [force_d5_preserves_first_round]
  exact round_step_same_word _ _ _ 1 0 (force_d5_keeps_m0 block target)

theorem force_d5_uses_target_word (block : Vector Word 16)
    (target : Word) :
    inputWord (forceD5 block target) 1 1 = d5TargetWord block target := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, forceD5] using
    modify_and_repair_keeps_changed_word Cryptopals.MD4.initial
      block ⟨4, by decide⟩ (d5TargetWord block target)

/-- Exact d5 targeting leaves both the first round and a5 unchanged. -/
theorem force_d5_exact (block : Vector Word 16) (target : Word) :
    (secondPrefix (forceD5 block target) 2)[1] = target := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix (forceD5 block target) 1) 1 1 (forceD5 block target))[1] = target
  rw [force_d5_preserves_a5]
  rw [second_round_step_output, force_d5_uses_target_word]
  exact force_second_word _ _ _ _ target (Cryptopals.MD4.shift 1 1)
    (md4_step_rotation_valid ⟨1, by decide⟩ ⟨1, by decide⟩)

def c5TargetWord (block : Vector Word 16) (target : Word) : Word :=
  let before := secondPrefix block 2
  recoverSecondWord before[0] before[1] before[2] before[3]
    target (Cryptopals.MD4.shift 1 2)

/-- The second-round c5 step consumes m8. Repair m9..m12 afterwards. -/
def forceC5 (block : Vector Word 16) (target : Word) : Vector Word 16 :=
  modifyAndRepair Cryptopals.MD4.initial block ⟨8, by decide⟩
    (c5TargetWord block target)

theorem force_c5_preserves_first_round (block : Vector Word 16)
    (target : Word) :
    firstRoundPrefix Cryptopals.MD4.initial (forceC5 block target) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  exact modify_and_repair_preserves_later_first_round
    Cryptopals.MD4.initial block ⟨8, by decide⟩
    (c5TargetWord block target) 16 (by decide)

theorem force_c5_keeps_m0 (block : Vector Word 16) (target : Word) :
    inputWord (forceC5 block target) 1 0 = inputWord block 1 0 := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, forceC5] using
    modify_and_repair_keeps_earlier_word Cryptopals.MD4.initial
      block ⟨8, by decide⟩ (c5TargetWord block target)
      ⟨0, by decide⟩ (by decide)

theorem force_c5_keeps_m4 (block : Vector Word 16) (target : Word) :
    inputWord (forceC5 block target) 1 1 = inputWord block 1 1 := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, forceC5] using
    modify_and_repair_keeps_earlier_word Cryptopals.MD4.initial
      block ⟨8, by decide⟩ (c5TargetWord block target)
      ⟨4, by decide⟩ (by decide)

theorem force_c5_preserves_a5 (block : Vector Word 16)
    (target : Word) :
    secondPrefix (forceC5 block target) 1 = secondPrefix block 1 := by
  change Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (forceC5 block target) 16)
    1 0 (forceC5 block target) =
    Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 16) 1 0 block
  rw [force_c5_preserves_first_round]
  exact round_step_same_word _ _ _ 1 0 (force_c5_keeps_m0 block target)

theorem force_c5_preserves_d5 (block : Vector Word 16)
    (target : Word) :
    secondPrefix (forceC5 block target) 2 = secondPrefix block 2 := by
  change Cryptopals.MD4.roundStep
    (secondPrefix (forceC5 block target) 1) 1 1 (forceC5 block target) =
    Cryptopals.MD4.roundStep (secondPrefix block 1) 1 1 block
  rw [force_c5_preserves_a5]
  exact round_step_same_word _ _ _ 1 1 (force_c5_keeps_m4 block target)

theorem force_c5_uses_target_word (block : Vector Word 16)
    (target : Word) :
    inputWord (forceC5 block target) 1 2 = c5TargetWord block target := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, forceC5] using
    modify_and_repair_keeps_changed_word Cryptopals.MD4.initial
      block ⟨8, by decide⟩ (c5TargetWord block target)

/-- Exact c5 targeting preserves the first round, a5, and d5. -/
theorem force_c5_exact (block : Vector Word 16) (target : Word) :
    (secondPrefix (forceC5 block target) 3)[1] = target := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix (forceC5 block target) 2) 1 2 (forceC5 block target))[1] = target
  rw [force_c5_preserves_d5]
  rw [second_round_step_output, force_c5_uses_target_word]
  exact force_second_word _ _ _ _ target (Cryptopals.MD4.shift 1 2)
    (md4_step_rotation_valid ⟨1, by decide⟩ ⟨2, by decide⟩)

/-- A deterministic alternative to probabilistic bit-by-bit correction for the
    first three steps of MD4's second round. -/
def forceA5D5C5 (block : Vector Word 16)
    (wantedA5 wantedD5 wantedC5 : Word) : Vector Word 16 :=
  forceC5 (forceD5 (forceA5 block wantedA5) wantedD5) wantedC5

theorem force_first_three_second_round_outputs
    (block : Vector Word 16) (wantedA5 wantedD5 wantedC5 : Word) :
    (secondPrefix (forceA5D5C5 block wantedA5 wantedD5 wantedC5) 1)[1] = wantedA5 ∧
    (secondPrefix (forceA5D5C5 block wantedA5 wantedD5 wantedC5) 2)[1] = wantedD5 ∧
    (secondPrefix (forceA5D5C5 block wantedA5 wantedD5 wantedC5) 3)[1] = wantedC5 := by
  constructor
  · change (secondPrefix (forceC5 (forceD5 (forceA5 block wantedA5)
      wantedD5) wantedC5) 1)[1] = wantedA5
    rw [force_c5_preserves_a5, force_d5_preserves_a5]
    simpa [secondPrefix] using force_a5_exact block wantedA5
  constructor
  · change (secondPrefix (forceC5 (forceD5 (forceA5 block wantedA5)
      wantedD5) wantedC5) 2)[1] = wantedD5
    rw [force_c5_preserves_d5]
    exact force_d5_exact (forceA5 block wantedA5) wantedD5
  · exact force_c5_exact (forceD5 (forceA5 block wantedA5) wantedD5)
      wantedC5

theorem force_first_three_preserves_first_round
    (block : Vector Word 16) (wantedA5 wantedD5 wantedC5 : Word) :
    firstRoundPrefix Cryptopals.MD4.initial
      (forceA5D5C5 block wantedA5 wantedD5 wantedC5) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  rw [forceA5D5C5, force_c5_preserves_first_round,
    force_d5_preserves_first_round, force_a5_preserves_first_round]

/-- Naito's b5 correction changes m11, then repairs m12..m15. -/
def changeM11 (block : Vector Word 16) (newWord : Word) : Vector Word 16 :=
  modifyAndRepair Cryptopals.MD4.initial block ⟨11, by decide⟩ newWord

theorem change_m11_preserves_first_round (block : Vector Word 16)
    (newWord : Word) :
    firstRoundPrefix Cryptopals.MD4.initial (changeM11 block newWord) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  exact modify_and_repair_preserves_later_first_round
    Cryptopals.MD4.initial block ⟨11, by decide⟩ newWord 16 (by decide)

theorem change_m11_keeps_m0 (block : Vector Word 16) (newWord : Word) :
    inputWord (changeM11 block newWord) 1 0 = inputWord block 1 0 := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, changeM11] using
    modify_and_repair_keeps_earlier_word Cryptopals.MD4.initial block
      ⟨11, by decide⟩ newWord ⟨0, by decide⟩ (by decide)

theorem change_m11_keeps_m4 (block : Vector Word 16) (newWord : Word) :
    inputWord (changeM11 block newWord) 1 1 = inputWord block 1 1 := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, changeM11] using
    modify_and_repair_keeps_earlier_word Cryptopals.MD4.initial block
      ⟨11, by decide⟩ newWord ⟨4, by decide⟩ (by decide)

theorem change_m11_keeps_m8 (block : Vector Word 16) (newWord : Word) :
    inputWord (changeM11 block newWord) 1 2 = inputWord block 1 2 := by
  simpa [inputWord, Cryptopals.MD4.wordIndex, changeM11] using
    modify_and_repair_keeps_earlier_word Cryptopals.MD4.initial block
      ⟨11, by decide⟩ newWord ⟨8, by decide⟩ (by decide)

theorem change_m11_preserves_a5 (block : Vector Word 16) (newWord : Word) :
    secondPrefix (changeM11 block newWord) 1 = secondPrefix block 1 := by
  change Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial (changeM11 block newWord) 16)
    1 0 (changeM11 block newWord) =
    Cryptopals.MD4.roundStep
      (firstRoundPrefix Cryptopals.MD4.initial block 16) 1 0 block
  rw [change_m11_preserves_first_round]
  exact round_step_same_word _ _ _ 1 0 (change_m11_keeps_m0 block newWord)

theorem change_m11_preserves_d5 (block : Vector Word 16) (newWord : Word) :
    secondPrefix (changeM11 block newWord) 2 = secondPrefix block 2 := by
  change Cryptopals.MD4.roundStep
    (secondPrefix (changeM11 block newWord) 1) 1 1 (changeM11 block newWord) =
    Cryptopals.MD4.roundStep (secondPrefix block 1) 1 1 block
  rw [change_m11_preserves_a5]
  exact round_step_same_word _ _ _ 1 1 (change_m11_keeps_m4 block newWord)

theorem change_m11_preserves_c5 (block : Vector Word 16) (newWord : Word) :
    secondPrefix (changeM11 block newWord) 3 = secondPrefix block 3 := by
  change Cryptopals.MD4.roundStep
    (secondPrefix (changeM11 block newWord) 2) 1 2 (changeM11 block newWord) =
    Cryptopals.MD4.roundStep (secondPrefix block 2) 1 2 block
  rw [change_m11_preserves_d5]
  exact round_step_same_word _ _ _ 1 2 (change_m11_keeps_m8 block newWord)

/-- After the m11 repair, the b5 step has precisely the original pre-b5
    state and consumes only the repaired m12 word. -/
theorem change_m11_b5_exact_word (block : Vector Word 16) (newWord : Word) :
    (secondPrefix (changeM11 block newWord) 4)[1] =
      forwardSecond (secondPrefix block 3)[0] (secondPrefix block 3)[1]
        (secondPrefix block 3)[2] (secondPrefix block 3)[3]
        (changeM11 block newWord)[12] 13 := by
  change (Cryptopals.MD4.roundStep
    (secondPrefix (changeM11 block newWord) 3) 1 3
    (changeM11 block newWord))[1] = _
  rw [change_m11_preserves_c5]
  simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
    second_round_step_output (secondPrefix block 3) (changeM11 block newWord) 3

theorem change_m11_b5_unchanged_if_m12_unchanged
    (block : Vector Word 16) (newWord : Word)
    (sameM12 : (changeM11 block newWord)[12] = block[12]) :
    (secondPrefix (changeM11 block newWord) 4)[1] =
      (secondPrefix block 4)[1] := by
  have original : (secondPrefix block 4)[1] =
      forwardSecond (secondPrefix block 3)[0] (secondPrefix block 3)[1]
        (secondPrefix block 3)[2] (secondPrefix block 3)[3] block[12] 13 := by
    change (Cryptopals.MD4.roundStep (secondPrefix block 3) 1 3 block)[1] = _
    simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
      second_round_step_output (secondPrefix block 3) block 3
  rw [change_m11_b5_exact_word, original, sameM12]

/-- Because the second-round step is invertible in its message word, the
    repaired m12 is the complete and exact cause of any b5 change. -/
theorem change_m11_b5_same_iff_m12_same
    (block : Vector Word 16) (newWord : Word) :
    (secondPrefix (changeM11 block newWord) 4)[1] =
      (secondPrefix block 4)[1] ↔
      (changeM11 block newWord)[12] = block[12] := by
  constructor
  · intro sameB5
    have original : (secondPrefix block 4)[1] =
        forwardSecond (secondPrefix block 3)[0] (secondPrefix block 3)[1]
          (secondPrefix block 3)[2] (secondPrefix block 3)[3] block[12] 13 := by
      change (Cryptopals.MD4.roundStep (secondPrefix block 3) 1 3 block)[1] = _
      simpa [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift] using
        second_round_step_output (secondPrefix block 3) block 3
    rw [change_m11_b5_exact_word, original] at sameB5
    have inverse := congrArg
      (recoverSecondWord (secondPrefix block 3)[0] (secondPrefix block 3)[1]
        (secondPrefix block 3)[2] (secondPrefix block 3)[3] · 13) sameB5
    have valid : validRotation 13 := by simp [validRotation]
    simpa only [recover_second_word _ _ _ _ _ 13 valid] using inverse
  · exact change_m11_b5_unchanged_if_m12_unchanged block newWord

end Cryptopals.MD4SecondRound55
