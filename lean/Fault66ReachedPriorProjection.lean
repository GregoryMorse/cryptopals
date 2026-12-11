import Fault66IndexedPriorQuerySet
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! A reached stage's prior projection covers every completed earlier stage.
It does not cover future stages. Both the reserved raw slots and the shared
output queries used by an earlier completed history are included. -/
namespace Cryptopals.Fault66ReachedPriorProjection

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66ProposedHistoryPairs

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample

theorem prior_raw_view_restrict
    (first second : RawSource)
    (current earlier : Fin 123) (currentCount earlierCount : Nat)
    (cutoff : earlier.val * attempts + earlierCount ≤
      current.val * attempts + currentCount)
    (same : priorRawView current currentCount first =
      priorRawView current currentCount second) :
    priorRawView earlier earlierCount first =
      priorRawView earlier earlierCount second := by
  funext sourceSlot
  exact congrFun same
    ⟨sourceSlot.1, lt_of_lt_of_le sourceSlot.2 cutoff⟩

theorem earlier_stage_cutoff_le
    (current earlier : Fin 123)
    (earlierStage : earlier.val < current.val)
    (earlierCount currentCount : Nat)
    (earlierBound : earlierCount ≤ attempts) :
    earlier.val * attempts + earlierCount ≤
      current.val * attempts + currentCount := by
  calc
    earlier.val * attempts + earlierCount ≤
        earlier.val * attempts + attempts :=
      Nat.add_le_add_left earlierBound _
    _ = (earlier.val + 1) * attempts := by ring
    _ ≤ current.val * attempts :=
      Nat.mul_le_mul_right attempts (by omega)
    _ ≤ current.val * attempts + currentCount :=
      Nat.le_add_right _ _

theorem earlier_stage_prior_raw_view_eq
    (first second : RawSource)
    (current earlier : Fin 123)
    (earlierStage : earlier.val < current.val)
    (currentCount earlierCount : Nat)
    (earlierBound : earlierCount ≤ attempts)
    (same : priorRawView current currentCount first =
      priorRawView current currentCount second) :
    priorRawView earlier earlierCount first =
      priorRawView earlier earlierCount second :=
  prior_raw_view_restrict first second current earlier currentCount
    earlierCount
    (earlier_stage_cutoff_le current earlier earlierStage
      earlierCount currentCount earlierBound) same

theorem earlier_global_prior_subset
    (frames : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat →
      Fin (Cryptopals.ConcreteCurve.challenge60Order - 1))
    (completed : Fin 123 → List Nat)
    (current earlier : Fin 123)
    (earlierStage : earlier.val < current.val)
    (currentHistory : List Nat) :
    globalPrior frames keys completed earlier (completed earlier) ⊆
      globalPrior frames keys completed current currentHistory := by
  classical
  intro input inEarlier
  rcases Finset.mem_union.mp inEarlier with inPrevious | inCurrent
  · unfold previousStagePairs at inPrevious
    rcases Finset.mem_biUnion.mp inPrevious with
      ⟨previous, previousMember, inHistory⟩
    have beforeEarlier : previous.val < earlier.val :=
      (Finset.mem_filter.mp previousMember).2
    exact previous_stage_pairs_in_global frames keys completed
      current previous (lt_trans beforeEarlier earlierStage)
      currentHistory inHistory
  · exact previous_stage_pairs_in_global frames keys completed
      current earlier earlierStage currentHistory inCurrent

theorem earlier_stage_fiber_of_reached_prior
    (frames : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ stage,
      (completed stage).length ≤ attempts)
    (current earlier : Fin 123)
    (earlierStage : earlier.val < current.val)
    (earlierCount : Nat) (earlierBound : earlierCount ≤ attempts)
    (earlierHistory : List Nat)
    (earlierHistoryEq : earlierHistory = completed earlier)
    (earlierHistoryBound : earlierHistory.length ≤ earlierCount)
    (currentCount : Nat) (currentBound : currentCount ≤ attempts)
    (currentHistory : List Nat)
    (historyBound : currentHistory.length ≤ currentCount)
    (same : priorRawView current currentCount firstRaw =
      priorRawView current currentCount secondRaw)
    (agree : ∀ input ∈ priorQuerySet frames current currentCount
      completed currentHistory
      (priorRawView current currentCount firstRaw),
      firstWorld input = secondWorld input) :
    priorRawView earlier earlierCount firstRaw =
      priorRawView earlier earlierCount secondRaw ∧
    ∀ input ∈ priorQuerySet frames earlier earlierCount
      completed earlierHistory
      (priorRawView earlier earlierCount firstRaw),
      firstWorld input = secondWorld input := by
  have rawEq := earlier_stage_prior_raw_view_eq firstRaw secondRaw
    current earlier earlierStage currentCount earlierCount
    earlierBound same
  refine ⟨rawEq, ?_⟩
  intro input inEarlier
  have earlierFactor := global_prior_factors_through_prior_raw_view
    frames firstRaw earlier earlierCount earlierBound completed
    completedBound earlierHistory earlierHistoryBound
  have currentFactor := global_prior_factors_through_prior_raw_view
    frames firstRaw current currentCount currentBound
    completed completedBound currentHistory historyBound
  rw [← earlierFactor] at inEarlier
  rw [earlierHistoryEq] at inEarlier
  apply agree input
  rw [← currentFactor]
  exact earlier_global_prior_subset frames (sourceKeys firstRaw)
    completed current earlier earlierStage currentHistory inEarlier

end Cryptopals.Fault66ReachedPriorProjection
