import MD4NaitoTrialPath55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoTrialLatePath55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Block := Vector (BitVec 32) 16

theorem masked_candidate_preserves_each_second_prefix
    (block : Block) (mask : BitVec 32) (count : Nat)
    (within : count ≤ 7)
    (sameFirst : firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask) 16 =
        firstRoundPrefix Cryptopals.MD4.initial block 16) :
    secondPrefix
      (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask) count =
        secondPrefix block count := by
  apply second_prefix_eq_of_same_first_and_words _ _ count sameFirst
  intro step bound
  have cases : step = 0 ∨ step = 1 ∨ step = 2 ∨ step = 3 ∨
      step = 4 ∨ step = 5 ∨ step = 6 := by omega
  rcases cases with h | h | h | h | h | h | h
  all_goals subst step
  all_goals first
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (Cryptopals.MD4NaitoThird55.naito_candidate_keeps_other_word
          block mask ⟨0, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (Cryptopals.MD4NaitoThird55.naito_candidate_keeps_other_word
          block mask ⟨4, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (Cryptopals.MD4NaitoThird55.naito_candidate_keeps_other_word
          block mask ⟨8, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (Cryptopals.MD4NaitoThird55.naito_candidate_keeps_other_word
          block mask ⟨12, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (Cryptopals.MD4NaitoThird55.naito_candidate_keeps_other_word
          block mask ⟨1, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (Cryptopals.MD4NaitoThird55.naito_candidate_keeps_other_word
          block mask ⟨5, by decide⟩ (by decide) (by decide))
    | simpa [inputWord, Cryptopals.MD4.wordIndex] using
        (Cryptopals.MD4NaitoThird55.naito_candidate_keeps_other_word
          block mask ⟨9, by decide⟩ (by decide) (by decide))

theorem masked_candidate_preserves_late_step
    (block : Block) (mask : BitVec 32)
    (same : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] =
      mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[2])
    (zero : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = 0)
    (ones : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] =
      mask)
    (step : Nat) (range : 14 ≤ step ∧ step ≤ 22) :
    Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask) step =
    Cryptopals.MD4Path55.stepWord block step := by
  let candidate := Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask
  have first := Cryptopals.MD4NaitoThird55.naito_candidate_preserves_first_round
    block mask same zero ones
  have second (count : Nat) (within : count ≤ 7) :
      (secondPrefix candidate count)[1] = (secondPrefix block count)[1] :=
    congrArg (fun state : Cryptopals.MD4.State => state[1])
      (masked_candidate_preserves_each_second_prefix block mask count within
        first)
  have cases : step = 14 ∨ step = 15 ∨ step = 16 ∨ step = 17 ∨
      step = 18 ∨ step = 19 ∨ step = 20 ∨ step = 21 ∨ step = 22 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact Cryptopals.MD4NaitoTrialPath55.masked_candidate_preserves_other_first_round_step
      block mask same zero ones 14 (Or.inr (by decide))
  · exact Cryptopals.MD4NaitoTrialPath55.masked_candidate_preserves_other_first_round_step
      block mask same zero ones 15 (Or.inr (by decide))
  · rw [Cryptopals.MD4PathBridge55.step16_eq_second1,
      Cryptopals.MD4PathBridge55.step16_eq_second1]
    exact second 1 (by decide)
  · rw [Cryptopals.MD4PathBridge55.step17_eq_second2,
      Cryptopals.MD4PathBridge55.step17_eq_second2]
    exact second 2 (by decide)
  · rw [Cryptopals.MD4PathBridge55.step18_eq_second3,
      Cryptopals.MD4PathBridge55.step18_eq_second3]
    exact second 3 (by decide)
  · rw [Cryptopals.MD4PathBridge55.step19_eq_second4,
      Cryptopals.MD4PathBridge55.step19_eq_second4]
    exact second 4 (by decide)
  · rw [Cryptopals.MD4PathBridge55.step20_eq_second5,
      Cryptopals.MD4PathBridge55.step20_eq_second5]
    exact second 5 (by decide)
  · rw [Cryptopals.MD4PathBridge55.step21_eq_second6,
      Cryptopals.MD4PathBridge55.step21_eq_second6]
    exact second 6 (by decide)
  · rw [Cryptopals.MD4PathBridge55.step22_eq_second7,
      Cryptopals.MD4PathBridge55.step22_eq_second7]
    exact second 7 (by decide)

theorem late_27_trial_step_ranges
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈
      Cryptopals.MD4PathBridge55.lateConditionsFromA5ThroughC6) :
    14 ≤ condition.lhsStep ∧ condition.lhsStep ≤ 22 ∧
      ((14 ≤ condition.rhsStep ∧ condition.rhsStep ≤ 22) ∨
        condition.rhsStep = 49) := by
  have certified :
      Cryptopals.MD4PathBridge55.lateConditionsFromA5ThroughC6.all
        (fun item => decide
          (14 ≤ item.lhsStep ∧ item.lhsStep ≤ 22 ∧
            ((14 ≤ item.rhsStep ∧ item.rhsStep ≤ 22) ∨
              item.rhsStep = 49))) = true := by
    decide +kernel
  simpa only [decide_eq_true_eq] using
    (List.all_eq_true.mp certified) condition member

theorem masked_candidate_preserves_late_27_conditions
    (block : Block) (mask : BitVec 32)
    (same : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] =
      mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[2])
    (zero : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = 0)
    (ones : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] =
      mask)
    (ready : Cryptopals.MD4PathBridge55.lateConditionsFromA5ThroughC6.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4PathBridge55.lateConditionsFromA5ThroughC6.all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask)) =
          true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsLow, lhsHigh, rhsRange⟩ :=
    late_27_trial_step_ranges condition member
  have lhs := masked_candidate_preserves_late_step block mask same zero ones
    condition.lhsStep ⟨lhsLow, lhsHigh⟩
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases rhsZero : condition.rhsStep = 49
  · simp only [rhsZero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, rhsZero,
      ↓reduceIte] using (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask)
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsRange with supported | impossible
    · exact congrArg (fun word : BitVec 32 =>
        word.getLsbD condition.rhsBit)
        (masked_candidate_preserves_late_step block mask same zero ones
          condition.rhsStep supported)
    · exact False.elim (rhsZero impossible)
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, rhsZero,
    ↓reduceIte] using (List.all_eq_true.mp ready) condition member

theorem indexed_trial_preserves_late_27_conditions
    (block : Block) (index : Nat)
    (shields : Cryptopals.MD4NaitoSourceShield55.freeShields block)
    (ready : Cryptopals.MD4PathBridge55.lateConditionsFromA5ThroughC6.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4PathBridge55.lateConditionsFromA5ThroughC6.all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4NaitoSearch55.trial block index)) = true := by
  let mask := Cryptopals.MD4NaitoThird55.maskOfBits
    (Cryptopals.MD4NaitoSearch55.selectedInputBits index)
  have subset : mask &&& Cryptopals.MD4NaitoThird55.freeB3Mask = mask :=
    Cryptopals.MD4NaitoSearch55.selected_index_mask_is_free index
  obtain ⟨same, zero, ones⟩ :=
    Cryptopals.MD4NaitoThird55.free_conditions_for_submask
      mask Cryptopals.MD4NaitoThird55.freeB3Mask
      (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 11)[2]
      (firstRoundPrefix Cryptopals.MD4.initial block 13)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1]
      subset shields.1 shields.2.1 shields.2.2
  rw [Cryptopals.MD4NaitoSearch55.trial_matches_direct_mask]
  exact masked_candidate_preserves_late_27_conditions block mask
    same zero ones ready

end Cryptopals.MD4NaitoTrialLatePath55
