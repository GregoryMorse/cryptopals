import PaddingCandidateBudget47
import PaddingSampler128

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingCandidateSampler47

open PaddingIntervals PaddingUniformBudget PaddingCandidateBudget47
open UniformBelowLayout UniformBelowTransfer UniformBelowProduct

/-- Whole finite raw-word event for a supplied candidate set: some bounded
sampling request exhausts, or a rival in that set survives every successful
draw. The draw space is fresh and uniform; this definition does not assert a
concrete random-generator implementation. -/
noncomputable def candidateBadStreams
    (message b : Int) (population space : Nat)
    (candidates : Finset (Fin population)) :
    Finset (Fin (candidateTrials candidates.card *
      samplerAttempts (candidateTrials candidates.card)) → Fin space) :=
  streamEvent space (samplerAttempts (candidateTrials candidates.card))
    (candidateTrials candidates.card)
    (anyFailure population space (samplerAttempts (candidateTrials candidates.card))
      (candidateTrials candidates.card) ∪
      selectedEvent population space (samplerAttempts (candidateTrials candidates.card))
        (candidateTrials candidates.card)
        (survivingCandidateEvent message b population candidates))

/-- The two allocated `2^-129` events combine into a whole-source `2^-128`
failure bound. The rival budget depends on the current candidate count. -/
theorem candidate_source_bad_count_128
    (message inverse b : Int) (population space : Nat)
    (candidates : Finset (Fin population))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population) :
    (candidateBadStreams message b population space candidates).card * 2 ^ 128 ≤
      space ^ (candidateTrials candidates.card *
        samplerAttempts (candidateTrials candidates.card)) := by
  have ideal := candidate_union_count_budget message inverse b population candidates
    largeB even wide byteWidth canonicalMessage inverseLaw
  have rejection := sampler_count_budget population space
    (candidateTrials candidates.card) within half
  exact whole_stream_budget population space
    (samplerAttempts (candidateTrials candidates.card))
    (candidateTrials candidates.card) 128 within (by omega)
    (survivingCandidateEvent message b population candidates) ideal rejection

theorem candidate_source_bad_fraction_128
    (message inverse b : Int) (population space : Nat)
    (candidates : Finset (Fin population))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population) :
    ((candidateBadStreams message b population space candidates).card : ℚ) /
      (space : ℚ) ^ (candidateTrials candidates.card *
        samplerAttempts (candidateTrials candidates.card)) ≤
        (1 : ℚ) / 2 ^ 128 := by
  have counted := candidate_source_bad_count_128 message inverse b population space
    candidates largeB even wide byteWidth canonicalMessage inverseLaw within half
  have positiveSpace : 0 < space := by omega
  have sourcePositive : (0 : ℚ) < (space : ℚ) ^
      (candidateTrials candidates.card *
        samplerAttempts (candidateTrials candidates.card)) :=
    pow_pos (Nat.cast_pos.mpr positiveSpace) _
  apply (div_le_div_iff₀ sourcePositive (pow_pos (by decide : (0 : ℚ) < 2) 128)).mpr
  simpa only [one_mul, Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat] using
    (Nat.cast_le (α := ℚ)).mpr counted

end Cryptopals.PaddingCandidateSampler47
