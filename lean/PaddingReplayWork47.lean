import PaddingMultiLinearWork47
import PaddingMergedComponentBound47
import PaddingSampledIntervals47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingReplayWork47

open PaddingIntervals PaddingOracleHostMerge PaddingOracleHostRefine
open PaddingSourceController PaddingRefinementWork47
open PaddingMultiLinearWork47 PaddingMergedComponentBound47
open PaddingSampledIntervals47

/-- Exact number of quotient proposals enumerated by accepted replay steps. -/
def replayProposals (oracle : Int → Bool) (modulus b : Int) :
    List (Option Nat) → List Interval → Nat
  | [], _ => 0
  | none :: rest, intervals => replayProposals oracle modulus b rest intervals
  | some value :: rest, intervals =>
      if oracle ((value : Int) + 1) then
        proposalCount intervals ((value : Int) + 1) modulus b +
          replayProposals oracle modulus b rest
            (refine intervals ((value : Int) + 1) modulus b)
      else replayProposals oracle modulus b rest intervals

/-- Exact insertion-sort comparisons in accepted replay refinements. -/
def replaySortComparisons (oracle : Int → Bool) (modulus b : Int) :
    List (Option Nat) → List Interval → Nat
  | [], _ => 0
  | none :: rest, intervals => replaySortComparisons oracle modulus b rest intervals
  | some value :: rest, intervals =>
      if oracle ((value : Int) + 1) then
        (sortMeasured (rawRefine intervals ((value : Int) + 1) modulus b)).2 +
          replaySortComparisons oracle modulus b rest
            (refine intervals ((value : Int) + 1) modulus b)
      else replaySortComparisons oracle modulus b rest intervals

theorem replay_work_le (oracle : Int → Bool) (modulus b : Int)
    (observations : List (Option Nat)) (intervals : List Interval)
    (bound : Nat) (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : IntervalDomain b intervals)
    (components : intervals.length ≤ b.toNat)
    (within : ∀ value, some value ∈ observations → value < bound) :
    let unit := b.toNat * (bound + 1)
    replayProposals oracle modulus b observations intervals ≤
      observations.length * unit ∧
    replaySortComparisons oracle modulus b observations intervals ≤
      observations.length * (unit * unit) := by
  induction observations generalizing intervals with
  | nil => simp [replayProposals, replaySortComparisons]
  | cons query rest ih =>
    let unit := b.toNat * (bound + 1)
    have restWithin : ∀ value, some value ∈ rest → value < bound := by
      intro value member
      exact within value (List.mem_cons_of_mem _ member)
    cases query with
    | none =>
      have tail := ih intervals domain components restWithin
      simp only [replayProposals, replaySortComparisons,
        List.length_cons, Nat.succ_mul]
      dsimp only [unit] at tail ⊢
      exact ⟨by omega, by omega⟩
    | some value =>
      by_cases accepted : oracle ((value : Int) + 1) = true
      · have valueBound : value < bound := within value (by simp)
        have positiveMultiplier : 0 ≤ (value : Int) + 1 := by omega
        have proposalBound := interval_list_proposal_count_bound
          intervals b modulus ((value : Int) + 1)
          positiveB threeB domain positiveMultiplier
        have multiplierBound : ((value : Int) + 1).toNat + 1 ≤ bound + 1 := by omega
        have proposalUnit : proposalCount intervals ((value : Int) + 1)
            modulus b ≤ unit := by
          exact Nat.le_trans proposalBound
            (Nat.le_trans (Nat.mul_le_mul_left _ multiplierBound)
              (Nat.mul_le_mul_right _ components))
        have sortBound := refine_sort_comparisons_le intervals
          ((value : Int) + 1) modulus b
        have sortUnit :
            (sortMeasured (rawRefine intervals ((value : Int) + 1) modulus b)).2 ≤
              unit * unit := by
          exact Nat.le_trans sortBound (Nat.mul_le_mul proposalUnit proposalUnit)
        have nextDomain := refine_domain b modulus ((value : Int) + 1)
          intervals domain
        have nextComponents := refine_components_le_width b modulus
          ((value : Int) + 1) intervals domain
        have tail := ih (refine intervals ((value : Int) + 1) modulus b)
          nextDomain nextComponents restWithin
        simp only [replayProposals, replaySortComparisons,
          ite_eq_left accepted, List.length_cons, Nat.succ_mul]
        dsimp only [unit] at proposalUnit sortUnit tail ⊢
        exact ⟨by omega, by omega⟩
      · have tail := ih intervals domain components restWithin
        simp only [replayProposals, replaySortComparisons,
          ite_eq_right accepted, List.length_cons, Nat.succ_mul]
        dsimp only [unit] at tail ⊢
        exact ⟨by omega, by omega⟩

theorem source_observations_below (population space : Nat)
    (words : Fin (PaddingUniformBudget.recoveryTrials population *
      PaddingUniformBudget.samplerAttempts
        (PaddingUniformBudget.recoveryTrials population)) → Fin space) :
    ∀ value, some value ∈ sourceObservations population space words →
      value < population := by
  intro value member
  obtain ⟨index, found⟩ :=
    (source_observation_mem population space words value).mp member
  rw [UniformBelowLayout.stream_outputs_source] at found
  exact UniformBelowSource.answer_in_range population _ value
    (by simpa only [UniformBelowCounting.tableSample] using found)

/-- Whole fallback refinement work, including sampler exhaustion. Each
source request contributes either no refinement or one bounded refinement. -/
theorem source_replay_work_le (oracle : Int → Bool) (population space : Nat)
    (b : Int) (intervals : List Interval)
    (words : Fin (PaddingUniformBudget.recoveryTrials population *
      PaddingUniformBudget.samplerAttempts
        (PaddingUniformBudget.recoveryTrials population)) → Fin space)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (domain : IntervalDomain b intervals)
    (components : intervals.length ≤ b.toNat) :
    let unit := b.toNat * (population + 1)
    replayProposals oracle (population : Int) b
      (sourceObservations population space words) intervals ≤
        PaddingUniformBudget.recoveryTrials population * unit ∧
    replaySortComparisons oracle (population : Int) b
      (sourceObservations population space words) intervals ≤
        PaddingUniformBudget.recoveryTrials population * (unit * unit) := by
  have work := replay_work_le oracle (population : Int) b
    (sourceObservations population space words) intervals population
    positiveB threeB domain components
    (source_observations_below population space words)
  simpa only [sourceObservations, List.length_map, List.length_finRange] using work

end Cryptopals.PaddingReplayWork47
