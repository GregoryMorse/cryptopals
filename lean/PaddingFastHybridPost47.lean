import PaddingFastHybridJoin47

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingFastHybridPost47

open Cryptopals.PaddingIntervals
open Cryptopals.PaddingOracleHistory
open Cryptopals.PaddingOracleSourceTrace
open Cryptopals.PaddingSourceController
open Cryptopals.PaddingCandidateDescent47
open Cryptopals.PaddingFastSourceRun47
open Cryptopals.PaddingFastHybridJoin47
open Cryptopals.PaddingAdaptiveResumeJoin47
open Cryptopals.PaddingSampledResume47
open Cryptopals.PaddingSampledIntervals47
open Cryptopals.PaddingSampler128
open Cryptopals.PaddingUniformBudget
open Cryptopals.UniformBelowLayout

/-- Recheck the compact adaptive interval state before invoking the bounded
    finite-source fallback. A singleton head needs no further observation. -/
def compactHybridPost (oracle : Int → Bool) (b : Int)
    (population space fuel : Nat) (words : SourceWords population space) : Option Int :=
  let result := compactRun oracle (population : Int) b (initialState b 0) fuel
  match result.answer with
  | some value => some value
  | none =>
      match readout result.state.intervals with
      | some value => some value
      | none =>
          ((replay oracle (population : Int) b
            (sourceObservations population space words) result.state.intervals).head?).map Prod.fst

theorem compact_post_readout_sound (oracle : Int → Bool) (message b : Int)
    (population fuel : Nat) (value : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (found : readout
      (compactRun oracle (population : Int) b (initialState b 0) fuel).state.intervals =
        some value) : value = message := by
  classical
  have firstDomain := initial_state_domain b 0 positiveB
  have firstRetained : message ∈ candidates b (initialState b 0).intervals := by
    change message ∈ candidates b [(2 * b, 3 * b - 1)]
    exact (initial_candidates_iff b message).mpr initial
  have invariant := run_domain_and_retains oracle message (population : Int) b
    (initialState b 0) fuel positiveB threeB firstDomain firstRetained honest
  have sameState := (compact_run_state_answer_calls oracle (population : Int) b
    (initialState b 0) fuel positiveB (by omega) firstDomain).1
  have contained := (Finset.mem_filter.mp invariant.2).2
  rw [← sameState] at contained
  have shape := readout_some _ value found
  rw [shape] at contained
  obtain ⟨interval, member, within⟩ := contained
  have equal : interval = (value, value) := by simpa using member
  subst interval
  dsimp only [Contains] at within
  omega

theorem good_stream_compact_post_recovers (message b : Int)
    (population space fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : SourceWords population space)
    (good : words ∉ badStreams message b population space) :
    compactHybridPost oracle b population space fuel words = some message := by
  have oldGood := good_stream_hybrid_recovers message b population space fuel
    positiveB threeB initial oracle honest words good
  have firstDomain := initial_state_domain b 0 positiveB
  have firstInside : ContainsAny (initialState b 0).intervals message := by
    change ContainsAny [(2 * b, 3 * b - 1)] message
    exact ⟨(2 * b, 3 * b - 1), by simp, by dsimp [Contains]; omega⟩
  cases answer :
      (compactRun oracle (population : Int) b (initialState b 0) fuel).answer with
  | some value =>
    have sound := compact_run_recovers oracle message value (population : Int) b
      (initialState b 0) fuel (by omega) (by omega) positiveB threeB
      firstDomain firstInside honest answer
    subst value
    simp only [compactHybridPost, answer]
  | none =>
    cases head : readout
        (compactRun oracle (population : Int) b (initialState b 0) fuel).state.intervals with
    | some value =>
      have sound := compact_post_readout_sound oracle message b population fuel
        value positiveB threeB initial honest head
      subst value
      simp only [compactHybridPost, answer, head]
    | none =>
      have same := compact_hybrid_eq_source oracle b population space fuel words
        positiveB threeB
      have postEq : compactHybridPost oracle b population space fuel words =
          compactHybridReadout oracle b population space fuel words := by
        simp only [compactHybridPost, compactHybridReadout, answer, head]
      rw [postEq, same]
      exact oldGood

noncomputable def compactPostFailure (message b : Int) (oracle : Int → Bool)
    (population space fuel : Nat) : Finset (SourceWords population space) := by
  classical
  exact Finset.univ.filter (fun words =>
    compactHybridPost oracle b population space fuel words ≠ some message)

theorem compact_post_failure_count_128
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
    (compactPostFailure message b oracle population space fuel).card * 2 ^ 128 ≤
      space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) := by
  classical
  have subset : compactPostFailure message b oracle population space fuel ⊆
      badStreams message b population space := by
    intro words member
    by_contra good
    exact (Finset.mem_filter.mp member).2
      (good_stream_compact_post_recovers message b population space fuel
        (by omega) (by omega) initial oracle honest words good)
  calc
    (compactPostFailure message b oracle population space fuel).card * 2 ^ 128 ≤
        (badStreams message b population space).card * 2 ^ 128 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
      source_bad_count_128 message inverse b population space largeB even wide
        byteWidth (by omega) inverseLaw within half

end Cryptopals.PaddingFastHybridPost47
