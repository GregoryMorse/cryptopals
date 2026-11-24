import PaddingCandidateDescent47
import PaddingSampler128

set_option autoImplicit false

namespace Cryptopals.PaddingSampledIntervals47
open PaddingIntervals PaddingOracleHistory PaddingOracleHostMerge PaddingSourceController
open PaddingCandidateDescent47
open PaddingSampler128 PaddingUniformBudget UniformBelowLayout

/-- A finite source observation contributes an interval refinement exactly
    when the honest oracle accepts its positive multiplier. -/
def sampledStep (oracle : Int → Bool) (modulus b : Int)
    (intervals : List Interval) : Option Nat → List Interval
  | none => intervals
  | some value =>
      if oracle ((value : Int) + 1) then
        refine intervals ((value : Int) + 1) modulus b
      else intervals

def replay (oracle : Int → Bool) (modulus b : Int)
    (observations : List (Option Nat)) (intervals : List Interval) : List Interval :=
  observations.foldl (sampledStep oracle modulus b) intervals

theorem candidates_sampled_step_iff (oracle : Int → Bool) (modulus b message : Int)
    (intervals : List Interval) (query : Option Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus) :
    message ∈ candidates b (sampledStep oracle modulus b intervals query) ↔
      message ∈ candidates b intervals ∧
        ∀ value, query = some value → oracle ((value : Int) + 1) = true →
          PrefixAccepted (message * ((value : Int) + 1)) modulus b := by
  cases query with
  | none => simp [sampledStep]
  | some value =>
      by_cases accepted : oracle ((value : Int) + 1) = true
      · simp only [sampledStep, accepted, ite_true]
        rw [candidates_refine_iff b modulus ((value : Int) + 1) message intervals
          positiveB (by omega) threeB (by omega)]
        simp [accepted]
      · simp [sampledStep, accepted]

/-- Exact candidate-set semantics of replaying any finite list of raw source
    observations. Exhausted requests and rejected queries leave the intervals
    unchanged; positive observations add precisely their modular condition. -/
theorem candidates_replay_iff (oracle : Int → Bool) (modulus b message : Int)
    (observations : List (Option Nat)) (intervals : List Interval)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus) :
    message ∈ candidates b (replay oracle modulus b observations intervals) ↔
      message ∈ candidates b intervals ∧
        ∀ value, some value ∈ observations → oracle ((value : Int) + 1) = true →
          PrefixAccepted (message * ((value : Int) + 1)) modulus b := by
  induction observations generalizing intervals with
  | nil => simp [replay]
  | cons query rest ih =>
      change message ∈ candidates b
        (replay oracle modulus b rest (sampledStep oracle modulus b intervals query)) ↔
          message ∈ candidates b intervals ∧
            ∀ value, some value ∈ query :: rest →
              oracle ((value : Int) + 1) = true →
                PrefixAccepted (message * ((value : Int) + 1)) modulus b
      rw [ih]
      rw [candidates_sampled_step_iff oracle modulus b message intervals query
        positiveB threeB]
      constructor
      · rintro ⟨⟨before, first⟩, later⟩
        refine ⟨before, ?_⟩
        intro value member accepted
        rcases List.mem_cons.mp member with head | tail
        · exact first value head.symm accepted
        · exact later value tail accepted
      · rintro ⟨before, all⟩
        refine ⟨⟨before, ?_⟩, ?_⟩
        · intro value same accepted
          exact all value (List.mem_cons.mpr (Or.inl same.symm)) accepted
        · intro value member accepted
          exact all value (List.mem_cons.mpr (Or.inr member)) accepted

def sourceObservations (population space : Nat)
    (words : Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space) :
    List (Option Nat) :=
  (List.finRange (recoveryTrials population)).map
    (streamOutputs population space (samplerAttempts (recoveryTrials population))
      (recoveryTrials population) words)

theorem source_observation_mem (population space : Nat)
    (words : Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space)
    (value : Nat) :
    some value ∈ sourceObservations population space words ↔
      ∃ index, streamOutputs population space (samplerAttempts (recoveryTrials population))
        (recoveryTrials population) words index = some value := by
  simp only [sourceObservations, List.mem_map, List.mem_finRange, true_and]

theorem initial_candidates_iff (b message : Int) :
    message ∈ candidates b [(2 * b, 3 * b - 1)] ↔
      2 * b ≤ message ∧ message < 3 * b := by
  classical
  constructor
  · intro member
    exact Finset.mem_Ico.mp (Finset.mem_filter.mp member).1
  · intro range
    apply Finset.mem_filter.mpr
    refine ⟨Finset.mem_Ico.mpr range, ?_⟩
    change ∃ interval ∈ [(2 * b, 3 * b - 1)], Contains interval message
    exact ⟨(2 * b, 3 * b - 1), by simp, by dsimp [Contains]; omega⟩

theorem replay_domain (oracle : Int → Bool) (modulus b : Int)
    (observations : List (Option Nat)) (intervals : List Interval)
    (domain : IntervalDomain b intervals) :
    IntervalDomain b (replay oracle modulus b observations intervals) := by
  induction observations generalizing intervals with
  | nil => simpa [replay] using domain
  | cons query rest ih =>
      change IntervalDomain b
        (replay oracle modulus b rest (sampledStep oracle modulus b intervals query))
      apply ih
      cases query with
      | none => simpa [sampledStep] using domain
      | some value =>
          by_cases accepted : oracle ((value : Int) + 1) = true
          · simpa [sampledStep, accepted] using
              (refine_domain b modulus ((value : Int) + 1) intervals domain)
          · simpa [sampledStep, accepted] using domain

/-- If a domain-valid interval list represents one candidate, its first
    interval is the exact singleton. No scan of the candidate population is
    required for this readout. -/
theorem head_of_singleton_candidates (b message : Int) (intervals : List Interval)
    (domain : IntervalDomain b intervals)
    (unique : candidates b intervals = {message}) :
    intervals.head? = some (message, message) := by
  classical
  cases intervals with
  | nil =>
      have member : message ∈ candidates b [] := by rw [unique]; simp
      have contained := (Finset.mem_filter.mp member).2
      simp [ContainsAny] at contained
  | cons first rest =>
      have bounds := domain first (by simp)
      have lowMember : first.1 ∈ candidates b (first :: rest) := by
        apply Finset.mem_filter.mpr
        refine ⟨Finset.mem_Ico.mpr ⟨bounds.1, by omega⟩, ?_⟩
        change ∃ interval ∈ first :: rest, Contains interval first.1
        exact ⟨first, by simp, by exact ⟨le_refl _, bounds.2.1⟩⟩
      have highMember : first.2 ∈ candidates b (first :: rest) := by
        apply Finset.mem_filter.mpr
        refine ⟨Finset.mem_Ico.mpr ⟨by omega, bounds.2.2⟩, ?_⟩
        change ∃ interval ∈ first :: rest, Contains interval first.2
        exact ⟨first, by simp, by exact ⟨bounds.2.1, le_refl _⟩⟩
      have lowEqual : first.1 = message :=
        Finset.mem_singleton.mp (by simpa only [unique] using lowMember)
      have highEqual : first.2 = message :=
        Finset.mem_singleton.mp (by simpa only [unique] using highMember)
      have firstEqual : first = (message, message) := by
        cases first with
        | mk low high => simp_all
      simp [firstEqual]

/-- The actual interval refinement list, replayed from the finite source,
    represents exactly the true padded message outside the source bad event. -/
theorem good_stream_interval_singleton (message b : Int) (population space : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space)
    (good : words ∉ badStreams message b population space) :
    candidates b (replay oracle (population : Int) b
      (sourceObservations population space words) [(2 * b, 3 * b - 1)]) =
        {message} := by
  classical
  apply Finset.Subset.antisymm
  · intro rival member
    obtain ⟨before, observed⟩ := (candidates_replay_iff oracle (population : Int) b
      rival (sourceObservations population space words) _ positiveB threeB).mp member
    have rivalRange := (initial_candidates_iff b rival).mp before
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
      (sourceObservations population space words) _ positiveB threeB).mpr
    refine ⟨(initial_candidates_iff b message).mpr initial, ?_⟩
    intro value _ accepted
    exact (honest _).1 accepted

theorem good_stream_interval_head (message b : Int) (population space : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space)
    (good : words ∉ badStreams message b population space) :
    (replay oracle (population : Int) b
      (sourceObservations population space words) [(2 * b, 3 * b - 1)]).head? =
        some (message, message) := by
  have initialDomain : IntervalDomain b [(2 * b, 3 * b - 1)] := by
    intro interval member
    simp only [List.mem_singleton] at member
    subst interval
    dsimp
    omega
  exact head_of_singleton_candidates b message _
    (replay_domain oracle (population : Int) b _ _ initialDomain)
    (good_stream_interval_singleton message b population space positiveB threeB
      initial oracle honest words good)

noncomputable def headReadoutFailure (message b : Int) (oracle : Int → Bool)
    (population space : Nat) :
    Finset (Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space) := by
  classical
  exact Finset.univ.filter (fun words =>
    (replay oracle (population : Int) b
      (sourceObservations population space words) [(2 * b, 3 * b - 1)]).head? ≠
        some (message, message))

theorem head_readout_failure_count_128 (message inverse b : Int) (population space : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    (headReadoutFailure message b oracle population space).card * 2 ^ 128 ≤
      space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) := by
  classical
  have canonicalMessage : 0 ≤ message ∧ message < (population : Int) := by omega
  have subset : headReadoutFailure message b oracle population space ⊆
      badStreams message b population space := by
    intro words member
    by_contra good
    have head := good_stream_interval_head message b population space
      (by omega) (by omega) initial oracle honest words good
    exact (Finset.mem_filter.mp member).2 head
  calc
    (headReadoutFailure message b oracle population space).card * 2 ^ 128 ≤
        (badStreams message b population space).card * 2 ^ 128 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
      source_bad_count_128 message inverse b population space largeB even wide
        byteWidth canonicalMessage inverseLaw within half

noncomputable def intervalReadoutFailure (message b : Int) (oracle : Int → Bool)
    (population space : Nat) :
    Finset (Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space) := by
  classical
  exact Finset.univ.filter (fun words =>
    candidates b (replay oracle (population : Int) b
      (sourceObservations population space words) [(2 * b, 3 * b - 1)]) ≠ {message})

/-- A concrete interval replay has the complete finite-source failure bound,
    including bounded sampler exhaustion. It does not describe the current
    adaptive selector or its runtime. -/
theorem interval_readout_failure_count_128 (message inverse b : Int) (population space : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    (intervalReadoutFailure message b oracle population space).card * 2 ^ 128 ≤
      space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) := by
  classical
  have canonicalMessage : 0 ≤ message ∧ message < (population : Int) := by omega
  have subset : intervalReadoutFailure message b oracle population space ⊆
      badStreams message b population space := by
    intro words member
    by_contra good
    have unique := good_stream_interval_singleton message b population space
      (by omega) (by omega) initial oracle honest words good
    exact (Finset.mem_filter.mp member).2 unique
  calc
    (intervalReadoutFailure message b oracle population space).card * 2 ^ 128 ≤
        (badStreams message b population space).card * 2 ^ 128 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
      source_bad_count_128 message inverse b population space largeB even wide
        byteWidth canonicalMessage inverseLaw within half

theorem interval_readout_failure_fraction_128 (message inverse b : Int) (population space : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    ((intervalReadoutFailure message b oracle population space).card : ℚ) /
      (space : ℚ) ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) ≤
        (1 : ℚ) / 2 ^ 128 := by
  have counted := interval_readout_failure_count_128 message inverse b population space
    largeB even wide byteWidth initial inverseLaw within half oracle honest
  have positiveSpace : 0 < space := by omega
  have sourcePositive : (0 : ℚ) < (space : ℚ) ^
      (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
    pow_pos (Nat.cast_pos.mpr positiveSpace) _
  apply (div_le_div_iff₀ sourcePositive (pow_pos (by decide : (0 : ℚ) < 2) 128)).mpr
  simpa only [one_mul, Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat] using
    (Nat.cast_le (α := ℚ)).mpr counted

end Cryptopals.PaddingSampledIntervals47
