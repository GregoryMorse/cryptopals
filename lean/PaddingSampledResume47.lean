import PaddingSampledIntervals47

set_option autoImplicit false

namespace Cryptopals.PaddingSampledResume47
open PaddingIntervals PaddingSourceController PaddingCandidateDescent47
open PaddingSampledIntervals47 PaddingSampler128 PaddingUniformBudget UniformBelowLayout

abbrev SourceWords (population space : Nat) :=
  Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space

/-- The finite-source replay works from any valid interval state that still
    contains the true message. The preceding state need not be independent of
    the later source words for this pointwise implication. -/
theorem good_stream_resume_singleton (message b : Int) (population space : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (intervals : List Interval) (retained : message ∈ candidates b intervals)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : SourceWords population space)
    (good : words ∉ badStreams message b population space) :
    candidates b (replay oracle (population : Int) b
      (sourceObservations population space words) intervals) = {message} := by
  classical
  apply Finset.Subset.antisymm
  · intro rival member
    obtain ⟨before, observed⟩ := (candidates_replay_iff oracle (population : Int) b
      rival (sourceObservations population space words) intervals positiveB threeB).mp member
    have range := Finset.mem_Ico.mp (Finset.mem_filter.mp before).1
    have canonicalRival : 0 ≤ rival ∧ rival < (population : Int) := by omega
    have equal := good_stream_identifies message rival b population space canonicalRival
      words good (by
        intro index value found trueAccepted
        exact observed value ((source_observation_mem population space words value).mpr
          ⟨index, found⟩) ((honest _).2 trueAccepted))
    exact Finset.mem_singleton.mpr equal.symm
  · intro rival member
    have equal : rival = message := Finset.mem_singleton.mp member
    subst rival
    apply (candidates_replay_iff oracle (population : Int) b message
      (sourceObservations population space words) intervals positiveB threeB).mpr
    refine ⟨retained, ?_⟩
    intro value _ accepted
    exact (honest _).1 accepted

theorem good_stream_resume_head (message b : Int) (population space : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (intervals : List Interval) (domain : IntervalDomain b intervals)
    (retained : message ∈ candidates b intervals)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : SourceWords population space)
    (good : words ∉ badStreams message b population space) :
    (replay oracle (population : Int) b
      (sourceObservations population space words) intervals).head? =
        some (message, message) :=
  head_of_singleton_candidates b message _
    (replay_domain oracle (population : Int) b _ intervals domain)
    (good_stream_resume_singleton message b population space positiveB threeB
      intervals retained oracle honest words good)

/-- The initial interval state may be a deterministic or source-dependent
    prefix computation; only its valid-domain and retention invariants matter. -/
noncomputable def resumeHeadFailure (message b : Int) (oracle : Int → Bool)
    (population space : Nat) (initialIntervals : SourceWords population space → List Interval) :
    Finset (SourceWords population space) := by
  classical
  exact Finset.univ.filter (fun words =>
    (replay oracle (population : Int) b
      (sourceObservations population space words) (initialIntervals words)).head? ≠
        some (message, message))

theorem resume_head_failure_count_128 (message inverse b : Int) (population space : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (initialIntervals : SourceWords population space → List Interval)
    (domain : ∀ words, IntervalDomain b (initialIntervals words))
    (retained : ∀ words, message ∈ candidates b (initialIntervals words)) :
    (resumeHeadFailure message b oracle population space initialIntervals).card * 2 ^ 128 ≤
      space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) := by
  classical
  have subset : resumeHeadFailure message b oracle population space initialIntervals ⊆
      badStreams message b population space := by
    intro words member
    by_contra good
    have head := good_stream_resume_head message b population space
      (by omega) (by omega) (initialIntervals words) (domain words)
      (retained words) oracle honest words good
    exact (Finset.mem_filter.mp member).2 head
  calc
    (resumeHeadFailure message b oracle population space initialIntervals).card * 2 ^ 128 ≤
        (badStreams message b population space).card * 2 ^ 128 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
      source_bad_count_128 message inverse b population space largeB even wide
        byteWidth canonicalMessage inverseLaw within half

end Cryptopals.PaddingSampledResume47
