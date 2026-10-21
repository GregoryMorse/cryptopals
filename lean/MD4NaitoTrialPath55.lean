import MD4NaitoSourceFinalShield55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoTrialPath55

open Cryptopals.MD4ModificationCore

abbrev Block := Vector (BitVec 32) 16

def stableFirstSide (step bit : Nat) : Prop :=
  step ≠ 11 ∨
    Cryptopals.MD4NaitoThird55.freeB3Mask.getLsbD bit = false

def stableFirstCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  stableFirstSide condition.lhsStep condition.lhsBit ∧
    stableFirstSide condition.rhsStep condition.rhsBit

/-- The 19 trial bits never touch a b3 output bit inspected by the
    first-round path checker. -/
theorem first_97_trial_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    stableFirstCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        ((item.lhsStep ≠ 11 ∨
            Cryptopals.MD4NaitoThird55.freeB3Mask.getLsbD
              item.lhsBit = false) ∧
          (item.rhsStep ≠ 11 ∨
            Cryptopals.MD4NaitoThird55.freeB3Mask.getLsbD
              item.rhsBit = false))) = true := by
    decide +kernel
  simpa only [stableFirstCondition, stableFirstSide,
    decide_eq_true_eq] using
    (List.all_eq_true.mp certified) condition member

theorem masked_candidate_preserves_prefix_before_b3
    (block : Block) (mask : BitVec 32) (steps : Nat)
    (early : steps ≤ 11) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask)
      steps = firstRoundPrefix Cryptopals.MD4.initial block steps := by
  unfold Cryptopals.MD4NaitoThird55.naitoMaskedCandidate
  calc
    firstRoundPrefix Cryptopals.MD4.initial
        (forceFirstRoundStep Cryptopals.MD4.initial
          (Cryptopals.MD4NaitoThird55.maskedB3Block block mask)
          ⟨15, by decide⟩
          (firstRoundPrefix Cryptopals.MD4.initial block 16)[1]) steps =
      firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4NaitoThird55.maskedB3Block block mask) steps :=
          force_first_round_step_preserves_prefix Cryptopals.MD4.initial
            _ ⟨15, by decide⟩ _ steps (by change steps ≤ 15; omega)
    _ = firstRoundPrefix Cryptopals.MD4.initial block steps := by
      unfold Cryptopals.MD4NaitoThird55.maskedB3Block
      exact prefix_rewrite_preserves_before Cryptopals.MD4.initial block
        ⟨11, by decide⟩ _ steps early

theorem masked_candidate_preserves_other_first_round_step
    (block : Block) (mask : BitVec 32)
    (same : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] =
      mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[2])
    (zero : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = 0)
    (ones : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] =
      mask)
    (step : Nat) (other : step < 11 ∨ (12 ≤ step ∧ step < 16)) :
    Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask) step =
    Cryptopals.MD4Path55.stepWord block step := by
  rcases other with early | later
  · rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ step
      (by omega),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ step
        (by omega)]
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (masked_candidate_preserves_prefix_before_b3 block mask (step + 1)
        (by omega))
  · have cases : step = 12 ∨ step = 13 ∨ step = 14 ∨ step = 15 := by omega
    rcases cases with rfl | rfl | rfl | rfl
    · rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 12
        (by decide),
        Cryptopals.MD4PathBridge55.path_step_is_first_round _ 12
          (by decide)]
      exact Cryptopals.MD4NaitoThird55.naito_candidate_preserves_a4
        block mask same
    · rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 13
        (by decide),
        Cryptopals.MD4PathBridge55.path_step_is_first_round _ 13
          (by decide)]
      exact Cryptopals.MD4NaitoThird55.naito_candidate_preserves_d4
        block mask same zero
    · rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 14
        (by decide),
        Cryptopals.MD4PathBridge55.path_step_is_first_round _ 14
          (by decide)]
      exact Cryptopals.MD4NaitoThird55.naito_candidate_preserves_c4
        block mask same zero ones
    · rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 15
        (by decide),
        Cryptopals.MD4PathBridge55.path_step_is_first_round _ 15
          (by decide)]
      exact Cryptopals.MD4NaitoThird55.naito_candidate_restores_b4
        block mask

theorem masked_candidate_preserves_stable_first_round_bit
    (block : Block) (mask : BitVec 32)
    (subset : mask &&& Cryptopals.MD4NaitoThird55.freeB3Mask = mask)
    (same : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[1] =
      mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 11)[2])
    (zero : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] = 0)
    (ones : mask &&& (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] =
      mask)
    (step bit : Nat) (within : step < 16)
    (stable : stableFirstSide step bit) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask)
      step).getLsbD bit =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD bit := by
  by_cases b3 : step = 11
  · subst step
    have freeZero :
        Cryptopals.MD4NaitoThird55.freeB3Mask.getLsbD bit = false :=
      stable.resolve_left (by decide)
    have subBit := congrArg (fun word : BitVec 32 => word.getLsbD bit) subset
    simp only [BitVec.getLsbD_and, freeZero, Bool.and_false] at subBit
    have maskZero : mask.getLsbD bit = false := subBit.symm
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ 11
      (by decide),
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ 11
        (by decide)]
    have b3State := congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4NaitoThird55.naito_candidate_state_after_b3 block mask)
    have b3Word :
        (firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask) 12)[1] =
        (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] ^^^ mask := by
      simpa [Cryptopals.MD4StateShift55.shiftState] using b3State
    rw [b3Word, BitVec.getLsbD_xor, maskZero, Bool.xor_false]
  · have other : step < 11 ∨ (12 ≤ step ∧ step < 16) := by omega
    exact congrArg (fun word : BitVec 32 => word.getLsbD bit)
      (masked_candidate_preserves_other_first_round_step block mask
        same zero ones step other)

theorem first_97_trial_step_ranges
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    condition.lhsStep < 16 ∧
      (condition.rhsStep < 16 ∨ condition.rhsStep = 48 ∨
        condition.rhsStep = 49) := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        (item.lhsStep < 16 ∧
          (item.rhsStep < 16 ∨ item.rhsStep = 48 ∨
            item.rhsStep = 49))) = true := by
    decide +kernel
  simpa only [decide_eq_true_eq] using
    (List.all_eq_true.mp certified) condition member

theorem masked_candidate_preserves_first_97_conditions
    (block : Block) (mask : BitVec 32)
    (subset : mask &&& Cryptopals.MD4NaitoThird55.freeB3Mask = mask)
    (shields : Cryptopals.MD4NaitoSourceShield55.freeShields block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block mask)) =
          true := by
  obtain ⟨same, zero, ones⟩ :=
    Cryptopals.MD4NaitoThird55.free_conditions_for_submask
      mask Cryptopals.MD4NaitoThird55.freeB3Mask
      (firstRoundPrefix Cryptopals.MD4.initial block 11)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 11)[2]
      (firstRoundPrefix Cryptopals.MD4.initial block 13)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 14)[1]
      subset shields.1 shields.2.1 shields.2.2
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsStable⟩ :=
    first_97_trial_stable_indices condition member
  obtain ⟨lhsRange, rhsRange⟩ := first_97_trial_step_ranges condition member
  have lhs := masked_candidate_preserves_stable_first_round_bit
    block mask subset same zero ones condition.lhsStep condition.lhsBit
      lhsRange lhsStable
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
    rcases rhsRange with within | initial | impossible
    · exact masked_candidate_preserves_stable_first_round_bit
        block mask subset same zero ones condition.rhsStep condition.rhsBit
          within rhsStable
    · rw [initial, Cryptopals.MD4PathBridge55.step48_eq_initial_b,
        Cryptopals.MD4PathBridge55.step48_eq_initial_b]
    · exact False.elim (rhsZero impossible)
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, rhsZero,
    ↓reduceIte] using (List.all_eq_true.mp ready) condition member

theorem indexed_trial_preserves_first_97_conditions
    (block : Block) (index : Nat)
    (shields : Cryptopals.MD4NaitoSourceShield55.freeShields block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4NaitoSearch55.trial block index)) = true := by
  rw [Cryptopals.MD4NaitoSearch55.trial_matches_direct_mask]
  exact masked_candidate_preserves_first_97_conditions block _
    (Cryptopals.MD4NaitoSearch55.selected_index_mask_is_free index)
    shields ready

end Cryptopals.MD4NaitoTrialPath55
