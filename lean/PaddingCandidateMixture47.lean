import PaddingCandidateResume47

set_option autoImplicit false

namespace Cryptopals.PaddingCandidateMixture47

open PaddingIntervals PaddingSourceController PaddingCandidateDescent47
open PaddingCandidateBudget47 PaddingCandidateResume47
open PaddingUniformBudget

/-- Failure fraction for the candidate-sized uniform source conditional on a
fixed interval state. Its event includes bounded-sampler exhaustion. -/
noncomputable def stateFailureRate
    (message b : Int) (oracle : Int → Bool) (population space : Nat)
    (intervals : List Interval) : ℚ :=
  ((candidateResumeHeadFailure message b oracle population space intervals).card : ℚ) /
    (space : ℚ) ^ (candidateTrials (intervalCandidateSet b population intervals).card *
      samplerAttempts (candidateTrials
        (intervalCandidateSet b population intervals).card))

/-- A finite mixture of conditional fresh-source experiments has the same
failure bound, regardless of the distribution of prior interval states.
Weights describe the prior-state law; conditional uniformity of the *fresh*
source is explicit in each `stateFailureRate`. No claim about a concrete RNG
or its independence from the prior controller is hidden in this theorem. -/
theorem weighted_fresh_source_failure_128
    (message inverse b : Int) (population space : Nat)
    (oracle : Int → Bool) (states : Finset (List Interval))
    (weight : List Interval → ℚ)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (valid : ∀ intervals ∈ states,
      IntervalDomain b intervals ∧ message ∈ candidates b intervals)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (weightNonnegative : ∀ intervals ∈ states, 0 ≤ weight intervals)
    (normalized : ∑ intervals ∈ states, weight intervals = 1) :
    (∑ intervals ∈ states,
      weight intervals * stateFailureRate message b oracle population space intervals) ≤
        (1 : ℚ) / 2 ^ 128 := by
  classical
  have pointwise : ∀ intervals ∈ states,
      stateFailureRate message b oracle population space intervals ≤
        (1 : ℚ) / 2 ^ 128 := by
    intro intervals member
    have admissible := valid intervals member
    exact candidate_resume_head_failure_fraction_128 message inverse b
      population space intervals largeB even wide byteWidth canonicalMessage
      inverseLaw within half admissible.1 admissible.2 oracle honest
  calc
    (∑ intervals ∈ states,
        weight intervals * stateFailureRate message b oracle population space intervals) ≤
      ∑ intervals ∈ states, weight intervals * ((1 : ℚ) / 2 ^ 128) := by
        apply Finset.sum_le_sum
        intro intervals member
        exact mul_le_mul_of_nonneg_left (pointwise intervals member)
          (weightNonnegative intervals member)
    _ = ((1 : ℚ) / 2 ^ 128) *
          (∑ intervals ∈ states, weight intervals) := by
        rw [Finset.mul_sum]
        apply Finset.sum_congr rfl
        intro intervals member
        ring
    _ = (1 : ℚ) / 2 ^ 128 := by rw [normalized, mul_one]

end Cryptopals.PaddingCandidateMixture47
