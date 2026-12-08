import PaddingFastSourceRun47
import PaddingAdaptiveResumeJoin47

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingFastHybridJoin47

open Cryptopals.PaddingIntervals
open Cryptopals.PaddingOracleSourceTrace
open Cryptopals.PaddingSourceController
open Cryptopals.PaddingFastSourceRun47
open Cryptopals.PaddingAdaptiveResumeJoin47
open Cryptopals.PaddingSampledResume47
open Cryptopals.PaddingSampledIntervals47
open Cryptopals.PaddingSampler128
open Cryptopals.PaddingUniformBudget
open Cryptopals.UniformBelowLayout

/-- Compact adaptive search followed by the existing bounded finite-source
    fallback when the adaptive search has no answer. -/
def compactHybridReadout (oracle : Int → Bool) (b : Int)
    (population space fuel : Nat) (words : SourceWords population space) : Option Int :=
  let result := compactRun oracle (population : Int) b (initialState b 0) fuel
  match result.answer with
  | some value => some value
  | none =>
      ((replay oracle (population : Int) b
        (sourceObservations population space words) result.state.intervals).head?).map Prod.fst

theorem compact_hybrid_eq_source (oracle : Int → Bool) (b : Int)
    (population space fuel : Nat) (words : SourceWords population space)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int)) :
    compactHybridReadout oracle b population space fuel words =
      hybridReadout oracle b population space fuel words := by
  have firstDomain := initial_state_domain b 0 positiveB
  have same := compact_run_state_answer_calls oracle (population : Int) b
    (initialState b 0) fuel positiveB (by omega) firstDomain
  simp only [compactHybridReadout, hybridReadout]
  rw [same.1, same.2.1]
  rfl

noncomputable def compactHybridFailure (message b : Int) (oracle : Int → Bool)
    (population space fuel : Nat) : Finset (SourceWords population space) := by
  classical
  exact Finset.univ.filter (fun words =>
    compactHybridReadout oracle b population space fuel words ≠ some message)

theorem compact_hybrid_failure_eq_source (message b : Int) (oracle : Int → Bool)
    (population space fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int)) :
    compactHybridFailure message b oracle population space fuel =
      hybridFailure message b oracle population space fuel := by
  classical
  ext words
  simp only [compactHybridFailure, hybridFailure, Finset.mem_filter,
    Finset.mem_univ, true_and]
  rw [compact_hybrid_eq_source oracle b population space fuel words positiveB threeB]

theorem compact_hybrid_failure_count_128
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
    (compactHybridFailure message b oracle population space fuel).card * 2 ^ 128 ≤
      space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) := by
  rw [compact_hybrid_failure_eq_source message b oracle population space fuel
    (by omega) (by omega)]
  exact hybrid_failure_count_128 message inverse b population space fuel
    largeB even wide byteWidth initial inverseLaw within half oracle honest

theorem compact_hybrid_adaptive_range_counts (oracle : Int → Bool) (b : Int)
    (population space fuel : Nat) (words : SourceWords population space)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int)) :
    (compactRun oracle (population : Int) b (initialState b 0) fuel).rangeCounts ≤
        fuel * ((3 * b.toNat).size + 1) ∧
      (sourceObservations population space words).length = recoveryTrials population := by
  constructor
  · exact compact_run_range_counts_le_fuel oracle (population : Int) b
      (initialState b 0) fuel positiveB (by omega)
      (initial_state_domain b 0 positiveB)
  · simp [sourceObservations]

end Cryptopals.PaddingFastHybridJoin47
