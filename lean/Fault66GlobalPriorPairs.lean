import Fault66ProposedHistoryPairs
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! A single fault-output function is shared across all 123 stages. The
conservative prior therefore includes proposed pair inputs from every
completed earlier stage, plus earlier trials in the current stage. -/
namespace Cryptopals.Fault66GlobalPriorPairs

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ProposedHistoryPairs

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

def earlierStages (stage : Fin 123) : Finset (Fin 123) :=
  Finset.univ.filter (fun previous => previous.val < stage.val)

theorem earlier_stages_card (stage : Fin 123) :
    (earlierStages stage).card = stage.val := by
  simpa [earlierStages, Nat.min_eq_right (Nat.le_of_lt stage.isLt)] using
    (Fin.card_filter_val_lt (n := 123) (m := stage.val))

noncomputable def previousStagePairs
    (frames : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (stage : Fin 123) : Finset (Point × Point) :=
  (earlierStages stage).biUnion
    (fun previous => historyPairs (frames previous) (keys previous)
      (completed previous))

noncomputable def globalPrior
    (frames : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (stage : Fin 123) (history : List Nat) :
    Finset (Point × Point) :=
  previousStagePairs frames keys completed stage ∪
    historyPairs (frames stage) (keys stage) history

theorem previous_stage_pairs_in_global
    (frames : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (stage previous : Fin 123)
    (earlier : previous.val < stage.val)
    (history : List Nat) :
    historyPairs (frames previous) (keys previous)
      (completed previous) ⊆
        globalPrior frames keys completed stage history := by
  classical
  intro pair inHistory
  apply Finset.mem_union_left
  exact Finset.mem_biUnion.mpr
    ⟨previous, Finset.mem_filter.mpr
      ⟨Finset.mem_univ _, earlier⟩, inHistory⟩

theorem current_stage_pairs_in_global
    (frames : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (stage : Fin 123) (history : List Nat) :
    historyPairs (frames stage) (keys stage) history ⊆
      globalPrior frames keys completed stage history := by
  classical
  exact Finset.subset_union_right

theorem previous_stage_pairs_card_le
    (frames : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (stage : Fin 123)
    (bounded : ∀ previous, (completed previous).length ≤ attempts) :
    (previousStagePairs frames keys completed stage).card ≤
      stage.val * attempts * callsPerTrial := by
  classical
  calc
    (previousStagePairs frames keys completed stage).card ≤
        ∑ previous ∈ earlierStages stage,
          (historyPairs (frames previous) (keys previous)
            (completed previous)).card :=
      Finset.card_biUnion_le
    _ ≤ ∑ previous ∈ earlierStages stage,
          (completed previous).length * callsPerTrial := by
      apply Finset.sum_le_sum
      intro previous _
      exact history_pairs_card_le (frames previous) (keys previous)
        (completed previous)
    _ ≤ ∑ _previous ∈ earlierStages stage,
          attempts * callsPerTrial := by
      apply Finset.sum_le_sum
      intro previous _
      exact Nat.mul_le_mul_right callsPerTrial (bounded previous)
    _ = stage.val * attempts * callsPerTrial := by
      simp [earlier_stages_card]
      ring

theorem global_prior_cap
    (frames : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (stage : Fin 123) (history : List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (historyBound : history.length ≤ attempts) :
    (globalPrior frames keys completed stage history).card ≤
      allocatedTrials * callsPerTrial := by
  classical
  have current := history_pairs_card_le
    (frames stage) (keys stage) history
  have previous := previous_stage_pairs_card_le
    frames keys completed stage completedBound
  have stageBound : stage.val + 1 ≤ 123 := by omega
  have trialBound : stage.val * attempts + history.length ≤
      123 * attempts := by
    calc
      stage.val * attempts + history.length ≤
          stage.val * attempts + attempts :=
        Nat.add_le_add_left historyBound _
      _ = (stage.val + 1) * attempts := by ring
      _ ≤ 123 * attempts :=
        Nat.mul_le_mul_right attempts stageBound
  calc
    (globalPrior frames keys completed stage history).card ≤
        (previousStagePairs frames keys completed stage).card +
          (historyPairs (frames stage) (keys stage) history).card :=
      Finset.card_union_le _ _
    _ ≤ stage.val * attempts * callsPerTrial +
          history.length * callsPerTrial := Nat.add_le_add previous current
    _ = (stage.val * attempts + history.length) * callsPerTrial := by ring
    _ ≤ allocatedTrials * callsPerTrial := by
      exact Nat.mul_le_mul_right callsPerTrial
        (by simpa only [allocatedTrials] using trialBound)

end Cryptopals.Fault66GlobalPriorPairs
