import PaddingCandidateResume47
import PaddingAdaptiveResumeJoin47

set_option autoImplicit false

namespace Cryptopals.PaddingCandidateHybrid47

open PaddingIntervals PaddingSourceController PaddingCandidateDescent47
open PaddingSampledIntervals47 PaddingCandidateBudget47
open PaddingCandidateResume47 PaddingCandidateSampler47
open PaddingAdaptiveResumeJoin47

def adaptiveIntervals (oracle : Int → Bool) (b : Int)
    (population fuel : Nat) : List Interval :=
  (run oracle (population : Int) b (initialState b 0) fuel).state.intervals

abbrev HybridWords (oracle : Int → Bool) (b : Int)
    (population space fuel : Nat) :=
  CandidateWords space
    (intervalCandidateSet b population (adaptiveIntervals oracle b population fuel)).card

/-- The actual adaptive controller is run first. Its final candidate set
determines the size of a fresh finite-source fallback. -/
noncomputable def candidateHybridReadout
    (oracle : Int → Bool) (b : Int) (population space fuel : Nat)
    (words : HybridWords oracle b population space fuel) : Option Int :=
  let result := run oracle (population : Int) b (initialState b 0) fuel
  match result.answer with
  | some value => some value
  | none =>
      ((replay oracle (population : Int) b
        (candidateObservations population space
          (intervalCandidateSet b population result.state.intervals).card words)
        result.state.intervals).head?).map Prod.fst

theorem candidate_hybrid_query_schedule_caps
    (oracle : Int → Bool) (b : Int) (population space fuel : Nat)
    (words : HybridWords oracle b population space fuel) :
    (run oracle (population : Int) b (initialState b 0) fuel).calls ≤ fuel ∧
      (candidateObservations population space
        (intervalCandidateSet b population
          (adaptiveIntervals oracle b population fuel)).card words).length =
        candidateTrials (intervalCandidateSet b population
          (adaptiveIntervals oracle b population fuel)).card := by
  constructor
  · exact (run_spec oracle (population : Int) b (initialState b 0) fuel).2.1
  · simp [candidateObservations]

theorem good_candidate_hybrid_recovers
    (message b : Int) (population space fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : HybridWords oracle b population space fuel)
    (good : words ∉ candidateBadStreams message b population space
      (intervalCandidateSet b population (adaptiveIntervals oracle b population fuel))) :
    candidateHybridReadout oracle b population space fuel words = some message := by
  classical
  have firstDomain := initial_state_domain b 0 positiveB
  have firstRetained : message ∈ candidates b (initialState b 0).intervals := by
    change message ∈ candidates b [(2 * b, 3 * b - 1)]
    exact (initial_candidates_iff b message).mpr initial
  have resultInvariant := run_domain_and_retains oracle message (population : Int) b
    (initialState b 0) fuel positiveB threeB firstDomain firstRetained honest
  cases answer : (run oracle (population : Int) b (initialState b 0) fuel).answer with
  | some value =>
      have equal := run_recovers oracle message value (population : Int) b
        (initialState b 0) fuel (by omega) (by omega) positiveB threeB
        (Finset.mem_filter.mp firstRetained).2 honest answer
      simp only [candidateHybridReadout, answer]
      exact congrArg some equal.symm
  | none =>
      have head := good_candidate_resume_head message b population space positiveB
        threeB (adaptiveIntervals oracle b population fuel)
        resultInvariant.1.1 resultInvariant.2 oracle honest words good
      simp only [candidateHybridReadout, answer, adaptiveIntervals] at head ⊢
      simp only [head, Option.map_some]

noncomputable def candidateHybridFailure
    (message b : Int) (oracle : Int → Bool)
    (population space fuel : Nat) :
    Finset (HybridWords oracle b population space fuel) := by
  classical
  exact Finset.univ.filter (fun words =>
    candidateHybridReadout oracle b population space fuel words ≠ some message)

/-- The abstract adaptive-first controller and its candidate-sized fresh
fallback have an exact whole-source `2^-128` failure count. This does not
assert practical execution cost or a concrete random-source coupling. -/
theorem candidate_hybrid_failure_count_128
    (message inverse b : Int) (population space fuel : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    (candidateHybridFailure message b oracle population space fuel).card * 2 ^ 128 ≤
      space ^ (candidateTrials
        (intervalCandidateSet b population
          (adaptiveIntervals oracle b population fuel)).card *
        PaddingUniformBudget.samplerAttempts (candidateTrials
          (intervalCandidateSet b population
            (adaptiveIntervals oracle b population fuel)).card)) := by
  classical
  have canonicalMessage : 0 ≤ message ∧ message < (population : Int) := by omega
  have subset : candidateHybridFailure message b oracle population space fuel ⊆
      candidateBadStreams message b population space
        (intervalCandidateSet b population
          (adaptiveIntervals oracle b population fuel)) := by
    intro words member
    by_contra good
    exact (Finset.mem_filter.mp member).2
      (good_candidate_hybrid_recovers message b population space fuel
        (by omega) (by omega) initial oracle honest words good)
  calc
    (candidateHybridFailure message b oracle population space fuel).card * 2 ^ 128 ≤
      (candidateBadStreams message b population space
        (intervalCandidateSet b population
          (adaptiveIntervals oracle b population fuel))).card * 2 ^ 128 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ space ^ (candidateTrials
      (intervalCandidateSet b population
        (adaptiveIntervals oracle b population fuel)).card *
        PaddingUniformBudget.samplerAttempts (candidateTrials
          (intervalCandidateSet b population
            (adaptiveIntervals oracle b population fuel)).card)) :=
      candidate_source_bad_count_128 message inverse b population space
        (intervalCandidateSet b population
          (adaptiveIntervals oracle b population fuel)) largeB even wide
        byteWidth canonicalMessage inverseLaw within half

theorem candidate_hybrid_failure_fraction_128
    (message inverse b : Int) (population space fuel : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    ((candidateHybridFailure message b oracle population space fuel).card : ℚ) /
      (space : ℚ) ^ (candidateTrials
        (intervalCandidateSet b population
          (adaptiveIntervals oracle b population fuel)).card *
        PaddingUniformBudget.samplerAttempts (candidateTrials
          (intervalCandidateSet b population
            (adaptiveIntervals oracle b population fuel)).card)) ≤
        (1 : ℚ) / 2 ^ 128 := by
  have counted := candidate_hybrid_failure_count_128 message inverse b
    population space fuel largeB even wide byteWidth initial inverseLaw
    within half oracle honest
  have positiveSpace : 0 < space := by omega
  have sourcePositive : (0 : ℚ) < (space : ℚ) ^
      (candidateTrials
        (intervalCandidateSet b population
          (adaptiveIntervals oracle b population fuel)).card *
        PaddingUniformBudget.samplerAttempts (candidateTrials
          (intervalCandidateSet b population
            (adaptiveIntervals oracle b population fuel)).card)) :=
    pow_pos (Nat.cast_pos.mpr positiveSpace) _
  apply (div_le_div_iff₀ sourcePositive (pow_pos (by decide : (0 : ℚ) < 2) 128)).mpr
  simpa only [one_mul, Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat] using
    (Nat.cast_le (α := ℚ)).mpr counted

end Cryptopals.PaddingCandidateHybrid47
