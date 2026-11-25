import PaddingCandidateHybrid47

set_option autoImplicit false

namespace Cryptopals.PaddingCandidateWork47

open PaddingIntervals PaddingSourceController PaddingCandidateDescent47
open PaddingCandidateBudget47 PaddingCandidateResume47 PaddingCandidateHybrid47
open PaddingUniformBudget

theorem union_bits_mono (lower upper : Nat) (ordered : lower ≤ upper) :
    CollisionProbabilityBudget.unionBits lower ≤
      CollisionProbabilityBudget.unionBits upper := by
  unfold CollisionProbabilityBudget.unionBits
  exact Nat.size_le_size (Nat.sub_le_sub_right ordered 1)

theorem candidate_trials_mono (lower upper : Nat) (ordered : lower ≤ upper) :
    candidateTrials lower ≤ candidateTrials upper := by
  have maxima : max 1 lower ≤ max 1 upper := by omega
  have bits := union_bits_mono (max 1 lower) (max 1 upper) maxima
  unfold candidateTrials
  exact Nat.mul_le_mul_left separationBlock (Nat.add_le_add_left bits 129)

theorem sampler_attempts_mono (lower upper : Nat) (ordered : lower ≤ upper) :
    samplerAttempts lower ≤ samplerAttempts upper := by
  unfold samplerAttempts
  exact Nat.add_le_add_left (Nat.size_le_size ordered) 129

def candidateWordBudget (count : Nat) : Nat :=
  candidateTrials count * samplerAttempts (candidateTrials count)

theorem two_candidate_word_budget : candidateWordBudget 2 = 5282201600 := by
  decide +kernel

theorem candidate_word_budget_mono (lower upper : Nat) (ordered : lower ≤ upper) :
    candidateWordBudget lower ≤ candidateWordBudget upper := by
  have trials := candidate_trials_mono lower upper ordered
  have attempts := sampler_attempts_mono
    (candidateTrials lower) (candidateTrials upper) trials
  unfold candidateWordBudget
  calc
    candidateTrials lower * samplerAttempts (candidateTrials lower) ≤
        candidateTrials upper * samplerAttempts (candidateTrials lower) :=
      Nat.mul_le_mul_right _ trials
    _ ≤ candidateTrials upper * samplerAttempts (candidateTrials upper) :=
      Nat.mul_le_mul_left _ attempts

/-- Encoding represented candidates as finite residues cannot increase their
number; the admissible initial byte window has at most `b` candidates. -/
theorem interval_candidate_card_le_width (b : Int) (population : Nat)
    (intervals : List Interval) :
    (intervalCandidateSet b population intervals).card ≤ b.toNat := by
  classical
  let encode : Fin population → Int := fun value => (value.val : Int)
  have injective : Function.Injective encode := by
    intro left right same
    apply Fin.ext
    dsimp only [encode] at same
    omega
  have subset : (intervalCandidateSet b population intervals).image encode ⊆
      candidates b intervals := by
    intro rival member
    obtain ⟨value, valueMember, same⟩ := Finset.mem_image.mp member
    subst rival
    have detail : (value.val : Int) ∈ candidates b intervals := by
      simpa only [intervalCandidateSet, Finset.mem_filter,
        Finset.mem_univ, true_and] using valueMember
    exact detail
  calc
    (intervalCandidateSet b population intervals).card =
        ((intervalCandidateSet b population intervals).image encode).card :=
      (Finset.card_image_of_injective _ injective).symm
    _ ≤ (candidates b intervals).card := Finset.card_le_card subset
    _ ≤ b.toNat := candidates_card_le_width b intervals

/-- The candidate-sized fresh-source schedule has an input-only cap derived
from the original block-width, independent of the adaptive path or outcome.
This finite cap is not claimed to be a practical execution budget. -/
theorem adaptive_candidate_schedule_input_bound
    (oracle : Int → Bool) (b : Int) (population space fuel : Nat)
    (words : HybridWords oracle b population space fuel) :
    (run oracle (population : Int) b (initialState b 0) fuel).calls ≤ fuel ∧
      (candidateObservations population space
        (intervalCandidateSet b population
          (adaptiveIntervals oracle b population fuel)).card words).length ≤
        candidateTrials b.toNat ∧
      candidateWordBudget
        (intervalCandidateSet b population
          (adaptiveIntervals oracle b population fuel)).card ≤
        candidateWordBudget b.toNat ∧
      (run oracle (population : Int) b (initialState b 0) fuel).calls +
        candidateWordBudget
          (intervalCandidateSet b population
            (adaptiveIntervals oracle b population fuel)).card ≤
          fuel + candidateWordBudget b.toNat := by
  have schedule := candidate_hybrid_query_schedule_caps oracle b population space fuel words
  have count := interval_candidate_card_le_width b population
    (adaptiveIntervals oracle b population fuel)
  have trials := candidate_trials_mono _ _ count
  have wordBudget := candidate_word_budget_mono _ _ count
  rw [schedule.2]
  exact ⟨schedule.1, trials, wordBudget, by omega⟩

end Cryptopals.PaddingCandidateWork47
