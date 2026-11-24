import PaddingSampledResume47

set_option autoImplicit false

namespace Cryptopals.PaddingAdaptiveResumeJoin47
open PaddingIntervals PaddingOracleHistory PaddingOracleHostMerge
open PaddingOracleSourceTrace PaddingSourceController PaddingCandidateDescent47
open PaddingSampledIntervals47 PaddingSampledResume47
open PaddingSampler128 PaddingUniformBudget UniformBelowLayout

/-- Any source trace preserves the valid interval domain, including its
    previous-multiplier state. -/
theorem source_execution_domain (accepts : Int → Prop) (modulus b : Int)
    (final state : State) (steps : List Step)
    (domain : StateDomain b state)
    (execution : SourceExecution accepts modulus b final state steps) :
    StateDomain b final := by
  induction steps generalizing state with
  | nil =>
      change state = final at execution
      subst final
      exact domain
  | cons step rest ih =>
      obtain ⟨_, positive, _, _, _, afterEqual, _, later⟩ := execution
      have nextDomain : StateDomain b (nextState state step) := by
        constructor
        · change IntervalDomain b step.after
          rw [afterEqual]
          exact refine_domain b modulus step.multiplier state.intervals domain.1
        · intro previous equal
          change some step.multiplier = some previous at equal
          have same := Option.some.inj equal
          omega
      exact ih (nextState state step) nextDomain later

/-- The actual adaptive `run` output satisfies both premises needed by the
    source-driven fallback, regardless of whether `run` found an answer. -/
theorem run_domain_and_retains (oracle : Int → Bool) (message modulus b : Int)
    (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (retained : message ∈ candidates b state.intervals)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b) :
    StateDomain b (run oracle modulus b state fuel).state ∧
      message ∈ candidates b (run oracle modulus b state fuel).state.intervals := by
  classical
  have source := (run_spec oracle modulus b state fuel).1
  have finalDomain := source_execution_domain (fun multiplier => oracle multiplier = true)
    modulus b (run oracle modulus b state fuel).state state
    (run oracle modulus b state fuel).steps domain source
  have truthSource := source_execution_transport
    (fun multiplier => oracle multiplier = true)
    (fun multiplier => PrefixAccepted (message * multiplier) modulus b)
    modulus b (run oracle modulus b state fuel).state state
    (run oracle modulus b state fuel).steps honest source
  have initialRange := (Finset.mem_filter.mp retained).1
  have initialContains := (Finset.mem_filter.mp retained).2
  have finalContains := source_execution_preserves message modulus b
    (run oracle modulus b state fuel).state state
    (run oracle modulus b state fuel).steps
    (by have bound := Finset.mem_Ico.mp initialRange; omega)
    (by omega) positiveB threeB initialContains truthSource
  exact ⟨finalDomain, Finset.mem_filter.mpr ⟨initialRange, finalContains⟩⟩

/-- Adaptive interval search is tried first. A bounded uniform-source replay
    resumes from its final intervals when it has no answer. -/
def hybridReadout (oracle : Int → Bool) (b : Int) (population space fuel : Nat)
    (words : SourceWords population space) : Option Int :=
  let result := run oracle (population : Int) b (initialState b 0) fuel
  match result.answer with
  | some value => some value
  | none =>
      ((replay oracle (population : Int) b
        (sourceObservations population space words) result.state.intervals).head?).map Prod.fst

theorem hybrid_query_schedule_caps (oracle : Int → Bool) (b : Int)
    (population space fuel : Nat) (words : SourceWords population space) :
    (run oracle (population : Int) b (initialState b 0) fuel).calls ≤ fuel ∧
      (sourceObservations population space words).length = recoveryTrials population := by
  constructor
  · exact (run_spec oracle (population : Int) b (initialState b 0) fuel).2.1
  · simp [sourceObservations]

theorem good_stream_hybrid_recovers (message b : Int) (population space fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : SourceWords population space)
    (good : words ∉ badStreams message b population space) :
    hybridReadout oracle b population space fuel words = some message := by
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
      simp only [hybridReadout, answer]
      exact congrArg some equal.symm
  | none =>
      have head := good_stream_resume_head message b population space positiveB threeB
        (run oracle (population : Int) b (initialState b 0) fuel).state.intervals
        resultInvariant.1.1 resultInvariant.2 oracle honest words good
      simp only [hybridReadout, answer, head, Option.map_some]

noncomputable def hybridFailure (message b : Int) (oracle : Int → Bool)
    (population space fuel : Nat) : Finset (SourceWords population space) := by
  classical
  exact Finset.univ.filter (fun words =>
    hybridReadout oracle b population space fuel words ≠ some message)

/-- The adaptive-first hybrid has a whole-source recovery guarantee. The
    bounded fallback is mathematically exact but may be too expensive for a
    practical implementation at the present recovery-trial profile. -/
theorem hybrid_failure_count_128 (message inverse b : Int) (population space fuel : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    (hybridFailure message b oracle population space fuel).card * 2 ^ 128 ≤
      space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) := by
  classical
  have canonicalMessage : 0 ≤ message ∧ message < (population : Int) := by omega
  have subset : hybridFailure message b oracle population space fuel ⊆
      badStreams message b population space := by
    intro words member
    by_contra good
    exact (Finset.mem_filter.mp member).2
      (good_stream_hybrid_recovers message b population space fuel
        (by omega) (by omega) initial oracle honest words good)
  calc
    (hybridFailure message b oracle population space fuel).card * 2 ^ 128 ≤
        (badStreams message b population space).card * 2 ^ 128 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
      source_bad_count_128 message inverse b population space largeB even wide
        byteWidth canonicalMessage inverseLaw within half

theorem hybrid_failure_fraction_128 (message inverse b : Int) (population space fuel : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    ((hybridFailure message b oracle population space fuel).card : ℚ) /
      (space : ℚ) ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) ≤
        (1 : ℚ) / 2 ^ 128 := by
  have counted := hybrid_failure_count_128 message inverse b population space fuel
    largeB even wide byteWidth initial inverseLaw within half oracle honest
  have positiveSpace : 0 < space := by omega
  have sourcePositive : (0 : ℚ) < (space : ℚ) ^
      (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
    pow_pos (Nat.cast_pos.mpr positiveSpace) _
  apply (div_le_div_iff₀ sourcePositive (pow_pos (by decide : (0 : ℚ) < 2) 128)).mpr
  simpa only [one_mul, Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat] using
    (Nat.cast_le (α := ℚ)).mpr counted

end Cryptopals.PaddingAdaptiveResumeJoin47
