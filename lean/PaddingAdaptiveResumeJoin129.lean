import PaddingAdaptiveResumeJoin47
import PaddingSampledResume129

set_option autoImplicit false

namespace Cryptopals.PaddingAdaptiveResumeJoin129
open PaddingIntervals PaddingOracleHistory PaddingOracleHostMerge
open PaddingOracleSourceTrace PaddingSourceController PaddingCandidateDescent47
open PaddingSampledIntervals47
open Cryptopals.PaddingAdaptiveResumeJoin47
open Cryptopals.PaddingSampledResume129 Cryptopals.PaddingSource129
open Cryptopals.PaddingSecurityBudget47

/-- The adaptive controller runs first; a no-result state is resumed with the
    longer, 130-allocation finite source profile. -/
def hybridReadout129 (oracle : Int → Bool) (b : Int) (population space fuel : Nat)
    (words : SourceWords129 population space) : Option Int :=
  let result := run oracle (population : Int) b (initialState b 0) fuel
  match result.answer with
  | some value => some value
  | none =>
      ((replay oracle (population : Int) b
        (sourceObservations129 population space words) result.state.intervals).head?).map Prod.fst

theorem hybrid_query_schedule_caps129 (oracle : Int → Bool) (b : Int)
    (population space fuel : Nat) (words : SourceWords129 population space) :
    (run oracle (population : Int) b (initialState b 0) fuel).calls ≤ fuel ∧
      (sourceObservations129 population space words).length =
        recoveryTrialsFor 130 population := by
  constructor
  · exact (run_spec oracle (population : Int) b (initialState b 0) fuel).2.1
  · simp [sourceObservations129]

theorem good_stream_hybrid_recovers129 (message b : Int) (population space fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : SourceWords129 population space)
    (good : words ∉ badStreams129 message b population space) :
    hybridReadout129 oracle b population space fuel words = some message := by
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
      simp only [hybridReadout129, answer]
      exact congrArg some equal.symm
  | none =>
      have head := good_stream_resume_head129 message b population space positiveB threeB
        (run oracle (population : Int) b (initialState b 0) fuel).state.intervals
        resultInvariant.1.1 resultInvariant.2 oracle honest words good
      simp only [hybridReadout129, answer, head, Option.map_some]

noncomputable def hybridFailure129 (message b : Int) (oracle : Int → Bool)
    (population space fuel : Nat) : Finset (SourceWords129 population space) := by
  classical
  exact Finset.univ.filter (fun words =>
    hybridReadout129 oracle b population space fuel words ≠ some message)

theorem hybrid_failure_count_129 (message inverse b : Int) (population space fuel : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    (hybridFailure129 message b oracle population space fuel).card * 2 ^ 129 ≤
      space ^ (recoveryTrialsFor 130 population *
        samplerAttemptsFor 130 (recoveryTrialsFor 130 population)) := by
  classical
  have canonicalMessage : 0 ≤ message ∧ message < (population : Int) := by omega
  have subset : hybridFailure129 message b oracle population space fuel ⊆
      badStreams129 message b population space := by
    intro words member
    by_contra good
    exact (Finset.mem_filter.mp member).2
      (good_stream_hybrid_recovers129 message b population space fuel
        (by omega) (by omega) initial oracle honest words good)
  calc
    (hybridFailure129 message b oracle population space fuel).card * 2 ^ 129 ≤
        (badStreams129 message b population space).card * 2 ^ 129 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ space ^ (recoveryTrialsFor 130 population *
        samplerAttemptsFor 130 (recoveryTrialsFor 130 population)) :=
      source_bad_count_129 message inverse b population space largeB even wide
        byteWidth canonicalMessage inverseLaw within half

end Cryptopals.PaddingAdaptiveResumeJoin129
