import PaddingCandidateSampler47
import PaddingSampledResume47

set_option autoImplicit false

namespace Cryptopals.PaddingCandidateResume47

open PaddingIntervals PaddingUniformBudget PaddingCandidateBudget47
open PaddingCandidateSampler47 PaddingSampledIntervals47
open PaddingSourceController PaddingCandidateDescent47
open UniformBelowLayout UniformBelowProduct UniformBelowTransfer

abbrev CandidateWords (space count : Nat) :=
  Fin (candidateTrials count * samplerAttempts (candidateTrials count)) → Fin space

def candidateObservations (population space count : Nat)
    (words : CandidateWords space count) : List (Option Nat) :=
  (List.finRange (candidateTrials count)).map
    (streamOutputs population space (samplerAttempts (candidateTrials count))
      (candidateTrials count) words)

theorem candidate_observation_mem (population space count : Nat)
    (words : CandidateWords space count) (value : Nat) :
    some value ∈ candidateObservations population space count words ↔
      ∃ index, streamOutputs population space (samplerAttempts (candidateTrials count))
        (candidateTrials count) words index = some value := by
  simp only [candidateObservations, List.mem_map, List.mem_finRange, true_and]

theorem candidate_bad_streams_mem (message b : Int) (population space : Nat)
    (candidates : Finset (Fin population))
    (words : CandidateWords space candidates.card) :
    words ∈ candidateBadStreams message b population space candidates ↔
      (∃ index, streamOutputs population space
        (samplerAttempts (candidateTrials candidates.card))
        (candidateTrials candidates.card) words index = none) ∨
      (∃ values ∈ survivingCandidateEvent message b population candidates,
        ∀ index, streamOutputs population space
          (samplerAttempts (candidateTrials candidates.card))
          (candidateTrials candidates.card) words index = some (values index).val) := by
  classical
  simp only [candidateBadStreams, streamEvent, Finset.mem_filter, Finset.mem_univ,
    true_and, Finset.mem_union, any_failure_mem, selected_event_mem, streamOutputs]

/-- Outside the candidate-sized whole-source event, every request succeeds
and every distinct rival in the supplied candidate set is contradicted. -/
theorem good_candidate_stream_separates
    (message b : Int) (population space : Nat)
    (candidates : Finset (Fin population))
    (words : CandidateWords space candidates.card)
    (good : words ∉ candidateBadStreams message b population space candidates) :
    ∃ values : Fin (candidateTrials candidates.card) → Fin population,
      (∀ index, streamOutputs population space
        (samplerAttempts (candidateTrials candidates.card))
        (candidateTrials candidates.card) words index = some (values index).val) ∧
      ∀ rival ∈ candidates, (rival.val : Int) ≠ message →
        ∃ index, values index ∈ goodQueries message (rival.val : Int) b population := by
  classical
  have noFailure : ∀ index, streamOutputs population space
      (samplerAttempts (candidateTrials candidates.card))
      (candidateTrials candidates.card) words index ≠ none := by
    intro index absent
    exact good ((candidate_bad_streams_mem message b population space candidates words).mpr
      (Or.inl ⟨index, absent⟩))
  have success := (all_success_mem population space
    (samplerAttempts (candidateTrials candidates.card))
    (candidateTrials candidates.card)
    (blockEquiv space (samplerAttempts (candidateTrials candidates.card))
      (candidateTrials candidates.card) words)).mpr noFailure
  rw [all_success_partition] at success
  obtain ⟨values, _, found⟩ := (selected_event_mem population space
    (samplerAttempts (candidateTrials candidates.card))
    (candidateTrials candidates.card) Finset.univ _).mp success
  refine ⟨values, found, ?_⟩
  intro rival rivalMember different
  by_contra absent
  have survives : values ∈ survivingCandidateEvent message b population candidates := by
    apply Finset.mem_filter.mpr
    refine ⟨Finset.mem_univ _, rival, rivalMember, different, ?_⟩
    intro index member
    exact absent ⟨index, member⟩
  exact good ((candidate_bad_streams_mem message b population space candidates words).mpr
    (Or.inr ⟨values, survives, found⟩))

theorem good_candidate_stream_identifies
    (message rival b : Int) (population space : Nat)
    (candidates : Finset (Fin population))
    (canonicalRival : 0 ≤ rival ∧ rival < (population : Int))
    (member : (⟨rival.toNat, by omega⟩ : Fin population) ∈ candidates)
    (words : CandidateWords space candidates.card)
    (good : words ∉ candidateBadStreams message b population space candidates)
    (compatible : ∀ index value,
      streamOutputs population space (samplerAttempts (candidateTrials candidates.card))
        (candidateTrials candidates.card) words index = some value →
      PrefixAccepted (message * ((value : Int) + 1)) (population : Int) b →
        PrefixAccepted (rival * ((value : Int) + 1)) (population : Int) b) :
    message = rival := by
  classical
  by_contra different
  obtain ⟨values, found, separates⟩ :=
    good_candidate_stream_separates message b population space candidates words good
  let candidate : Fin population := ⟨rival.toNat, by omega⟩
  have candidateValue : (candidate.val : Int) = rival := by
    dsimp only [candidate]
    omega
  obtain ⟨index, witness⟩ := separates candidate member
    (by rw [candidateValue]; omega)
  have pair := (Finset.mem_filter.mp witness).2
  rw [candidateValue] at pair
  exact pair.2 (compatible index (values index).val (found index) pair.1)

noncomputable def intervalCandidateSet (b : Int) (population : Nat)
    (intervals : List Interval) : Finset (Fin population) := by
  classical
  exact Finset.univ.filter
    (fun value => (value.val : Int) ∈ candidates b intervals)

theorem interval_candidate_member (b : Int) (population : Nat)
    (intervals : List Interval) (rival : Int)
    (canonical : 0 ≤ rival ∧ rival < (population : Int))
    (member : rival ∈ candidates b intervals) :
    (⟨rival.toNat, by omega⟩ : Fin population) ∈
      intervalCandidateSet b population intervals := by
  classical
  have value : ((⟨rival.toNat, by omega⟩ : Fin population).val : Int) = rival := by
    change Int.ofNat rival.toNat = rival
    exact Int.toNat_of_nonneg canonical.1
  simp only [intervalCandidateSet, Finset.mem_filter, Finset.mem_univ, true_and]
  rw [value]
  exact member

/-- The candidate-sized fresh source identifies the sole candidate in any
fixed valid interval state retaining the true message. The source event is
charged only to the state's actual finite candidate set. -/
theorem good_candidate_resume_singleton
    (message b : Int) (population space : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (intervals : List Interval) (retained : message ∈ candidates b intervals)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : CandidateWords space (intervalCandidateSet b population intervals).card)
    (good : words ∉ candidateBadStreams message b population space
      (intervalCandidateSet b population intervals)) :
    candidates b (replay oracle (population : Int) b
      (candidateObservations population space
        (intervalCandidateSet b population intervals).card words) intervals) =
        {message} := by
  classical
  apply Finset.Subset.antisymm
  · intro rival member
    obtain ⟨before, observed⟩ := (candidates_replay_iff oracle (population : Int) b
      rival (candidateObservations population space
        (intervalCandidateSet b population intervals).card words)
      intervals positiveB threeB).mp member
    have range := Finset.mem_Ico.mp (Finset.mem_filter.mp before).1
    have canonicalRival : 0 ≤ rival ∧ rival < (population : Int) := by omega
    have rivalMember := interval_candidate_member b population intervals rival
      canonicalRival before
    have equal := good_candidate_stream_identifies message rival b population space
      (intervalCandidateSet b population intervals) canonicalRival rivalMember
      words good (by
        intro index value found trueAccepted
        exact observed value
          ((candidate_observation_mem population space
            (intervalCandidateSet b population intervals).card words value).mpr
              ⟨index, found⟩) ((honest _).2 trueAccepted))
    exact Finset.mem_singleton.mpr equal.symm
  · intro rival member
    have equal : rival = message := Finset.mem_singleton.mp member
    subst rival
    apply (candidates_replay_iff oracle (population : Int) b message
      (candidateObservations population space
        (intervalCandidateSet b population intervals).card words)
      intervals positiveB threeB).mpr
    refine ⟨retained, ?_⟩
    intro value _ accepted
    exact (honest _).1 accepted

theorem good_candidate_resume_head
    (message b : Int) (population space : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (intervals : List Interval) (domain : IntervalDomain b intervals)
    (retained : message ∈ candidates b intervals)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : CandidateWords space (intervalCandidateSet b population intervals).card)
    (good : words ∉ candidateBadStreams message b population space
      (intervalCandidateSet b population intervals)) :
    (replay oracle (population : Int) b
      (candidateObservations population space
        (intervalCandidateSet b population intervals).card words) intervals).head? =
          some (message, message) :=
  head_of_singleton_candidates b message _
    (replay_domain oracle (population : Int) b _ intervals domain)
    (good_candidate_resume_singleton message b population space positiveB threeB
      intervals retained oracle honest words good)

noncomputable def candidateResumeHeadFailure
    (message b : Int) (oracle : Int → Bool) (population space : Nat)
    (intervals : List Interval) :
    Finset (CandidateWords space (intervalCandidateSet b population intervals).card) := by
  classical
  exact Finset.univ.filter (fun words =>
    (replay oracle (population : Int) b
      (candidateObservations population space
        (intervalCandidateSet b population intervals).card words) intervals).head? ≠
          some (message, message))

/-- For any fixed valid interval state, the exact candidate-sized fresh source
has a whole `2^-128` head-readout failure bound, including source exhaustion.
Conditioning this pointwise law on a prior adaptive state requires a separate
fresh-source product/counting join. -/
theorem candidate_resume_head_failure_count_128
    (message inverse b : Int) (population space : Nat)
    (intervals : List Interval)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (domain : IntervalDomain b intervals)
    (retained : message ∈ candidates b intervals)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    (candidateResumeHeadFailure message b oracle population space intervals).card *
        2 ^ 128 ≤
      space ^ (candidateTrials (intervalCandidateSet b population intervals).card *
        samplerAttempts (candidateTrials
          (intervalCandidateSet b population intervals).card)) := by
  classical
  have subset : candidateResumeHeadFailure message b oracle population space intervals ⊆
      candidateBadStreams message b population space
        (intervalCandidateSet b population intervals) := by
    intro words member
    by_contra good
    have head := good_candidate_resume_head message b population space
      (by omega) (by omega) intervals domain retained oracle honest words good
    exact (Finset.mem_filter.mp member).2 head
  calc
    (candidateResumeHeadFailure message b oracle population space intervals).card *
        2 ^ 128 ≤
      (candidateBadStreams message b population space
        (intervalCandidateSet b population intervals)).card * 2 ^ 128 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ space ^ (candidateTrials (intervalCandidateSet b population intervals).card *
      samplerAttempts (candidateTrials
        (intervalCandidateSet b population intervals).card)) :=
      candidate_source_bad_count_128 message inverse b population space
        (intervalCandidateSet b population intervals) largeB even wide byteWidth
        canonicalMessage inverseLaw within half

theorem candidate_resume_head_failure_fraction_128
    (message inverse b : Int) (population space : Nat)
    (intervals : List Interval)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (domain : IntervalDomain b intervals)
    (retained : message ∈ candidates b intervals)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    ((candidateResumeHeadFailure message b oracle population space intervals).card : ℚ) /
      (space : ℚ) ^ (candidateTrials (intervalCandidateSet b population intervals).card *
        samplerAttempts (candidateTrials
          (intervalCandidateSet b population intervals).card)) ≤
        (1 : ℚ) / 2 ^ 128 := by
  have counted := candidate_resume_head_failure_count_128 message inverse b
    population space intervals largeB even wide byteWidth canonicalMessage
    inverseLaw within half domain retained oracle honest
  have positiveSpace : 0 < space := by omega
  have sourcePositive : (0 : ℚ) < (space : ℚ) ^
      (candidateTrials (intervalCandidateSet b population intervals).card *
        samplerAttempts (candidateTrials
          (intervalCandidateSet b population intervals).card)) :=
    pow_pos (Nat.cast_pos.mpr positiveSpace) _
  apply (div_le_div_iff₀ sourcePositive (pow_pos (by decide : (0 : ℚ) < 2) 128)).mpr
  simpa only [one_mul, Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat] using
    (Nat.cast_le (α := ℚ)).mpr counted

end Cryptopals.PaddingCandidateResume47
