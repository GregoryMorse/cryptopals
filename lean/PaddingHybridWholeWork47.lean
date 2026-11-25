import PaddingReplayWork47
import PaddingAdaptiveResumeJoin47
import PaddingWholeWork47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingHybridWholeWork47

open PaddingIntervals PaddingSourceController PaddingOracleSourceTrace
open PaddingWholeWork47 PaddingWholeMultiplierCap47
open PaddingMergedComponentBound47 PaddingReplayWork47
open PaddingAdaptiveResumeJoin47 PaddingSampledIntervals47
open PaddingSampledResume47 PaddingUniformBudget

/-- The adaptive run and finite-source fallback both have explicit work
bounds on the source's interval domain, including an exhausted run. -/
theorem hybrid_whole_work_le (oracle : Int → Bool) (population space fuel : Nat)
    (b : Int) (words : SourceWords population space)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int)) :
    let start := initialState b 0
    let result := run oracle (population : Int) b start fuel
    let adaptiveUnit := b.toNat *
      ((cap (population : Int) b fuel fuel).toNat + 1)
    let replayUnit := b.toNat * (population + 1)
    result.calls ≤ fuel ∧
      proposalsAlong (population : Int) b start result.steps ≤
        fuel * adaptiveUnit ∧
      sortComparisonsAlong (population : Int) b start result.steps ≤
        fuel * (adaptiveUnit * adaptiveUnit) ∧
      replayProposals oracle (population : Int) b
        (sourceObservations population space words) result.state.intervals ≤
        recoveryTrials population * replayUnit ∧
      replaySortComparisons oracle (population : Int) b
        (sourceObservations population space words) result.state.intervals ≤
        recoveryTrials population * (replayUnit * replayUnit) := by
  let start := initialState b 0
  let result := run oracle (population : Int) b start fuel
  have startDomain : StateDomain b start :=
    initial_state_domain b 0 positiveB
  have startComponents : start.intervals.length ≤ b.toNat := by
    simp only [start, initialState, List.length_cons, List.length_nil]
    omega
  have startCap : start.previous.getD 0 ≤
      cap (population : Int) b fuel 0 := by
    simp [start, initialState, cap]
  have adaptive := run_work_le oracle (population : Int) b start
    fuel fuel 0 positiveB threeB startDomain startComponents startCap (by omega)
  have execution := (run_spec oracle (population : Int) b start fuel).1
  have callBound := (run_spec oracle (population : Int) b start fuel).2.1
  have finalDomain := source_execution_domain
    (fun multiplier => oracle multiplier = true) (population : Int) b
    result.state start result.steps startDomain execution
  have finalComponents := source_execution_final_components_le_width
    (fun multiplier => oracle multiplier = true) (population : Int) b
    result.state start result.steps startDomain.1 startComponents execution
  have fallback := source_replay_work_le oracle population space b
    result.state.intervals words positiveB threeB finalDomain.1 finalComponents
  exact ⟨callBound, adaptive.1, adaptive.2, fallback.1, fallback.2⟩

/-- A single statement of finite work and the whole-source failure bound.
The finite source schedule can still be too expensive operationally. -/
theorem hybrid_failure_and_work_128
    (message inverse b : Int) (population space fuel : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (initial : 2 * b ≤ message ∧ message < 3 * b)
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : SourceWords population space) :
    let start := initialState b 0
    let result := run oracle (population : Int) b start fuel
    let adaptiveUnit := b.toNat *
      ((cap (population : Int) b fuel fuel).toNat + 1)
    let replayUnit := b.toNat * (population + 1)
    (hybridFailure message b oracle population space fuel).card * 2 ^ 128 ≤
      space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) ∧
    result.calls ≤ fuel ∧
      proposalsAlong (population : Int) b start result.steps ≤
        fuel * adaptiveUnit ∧
      sortComparisonsAlong (population : Int) b start result.steps ≤
        fuel * (adaptiveUnit * adaptiveUnit) ∧
      replayProposals oracle (population : Int) b
        (sourceObservations population space words) result.state.intervals ≤
        recoveryTrials population * replayUnit ∧
      replaySortComparisons oracle (population : Int) b
        (sourceObservations population space words) result.state.intervals ≤
        recoveryTrials population * (replayUnit * replayUnit) := by
  have failure := hybrid_failure_count_128 message inverse b population space fuel
    largeB even wide byteWidth initial inverseLaw within half oracle honest
  have work := hybrid_whole_work_le oracle population space fuel b words
    (by omega) (by omega)
  exact ⟨failure, work.1, work.2.1, work.2.2.1,
    work.2.2.2.1, work.2.2.2.2⟩

end Cryptopals.PaddingHybridWholeWork47
