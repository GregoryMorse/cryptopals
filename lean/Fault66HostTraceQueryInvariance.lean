import Fault66DirectConstructedTrace
import Fault66ProposedHistoryPairs
import Fault66GlobalPriorPairs
import Fault66GlobalPriorFrames
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Adaptive oracle-query traces are determined by the outputs on their
own previously proposed input pairs. Agreement on those pairs forces the
same indexed choices at every later history; unseen outputs cannot affect
whether that trace prefix was reached. -/
namespace Cryptopals.Fault66HostTraceQueryInvariance

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66JointSourceTrialMass
open Cryptopals.Fault66ActualPairOutcomeCount
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66IndexedSourceHazard
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66GlobalPriorFrames

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

theorem required_inputs_subset_proposed
    (frame : SourceFrame) (key : Fin (order - 1)) :
    insert (targetInput frame.known frame.targeted key)
      (clearInputs frame.known (fullBits frame) frame.targeted key) ⊆
        proposedInputs frame key := by
  classical
  intro input inRequired
  rcases Finset.mem_insert.mp inRequired with target | clear
  · subst input
    apply Finset.mem_image.mpr
    exact ⟨targetedPair (Cryptopals.FaultOracle.coefficient 1 frame.known)
      frame.targeted,
      targeted_pair_in_proposed frame.known (fullBits frame)
        frame.targeted, rfl⟩
  · obtain ⟨pair, inClear, equal⟩ := Finset.mem_image.mp clear
    apply Finset.mem_image.mpr
    exact ⟨pair,
      required_clear_subset_proposed frame.known (fullBits frame)
        frame.targeted inClear, equal⟩

theorem host_index_eq_of_proposed_agreement
    (frame : SourceFrame) (key : Fin (order - 1))
    (first second : Point × Point → Sample)
    (agree : ∀ input ∈ proposedInputs frame key,
      first input = second input) :
    hostIndex frame key first = hostIndex frame key second := by
  have assignmentEq :
      (fun input : PairInput
        (clearInputs frame.known (fullBits frame) frame.targeted key)
        (targetInput frame.known frame.targeted key) =>
          first input.val) =
      (fun input : PairInput
        (clearInputs frame.known (fullBits frame) frame.targeted key)
        (targetInput frame.known frame.targeted key) =>
          second input.val) := by
    funext input
    exact agree input.val
      (required_inputs_subset_proposed frame key input.property)
  unfold hostIndex
  rw [assignmentEq]

noncomputable def queryPairs
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (outputs : Point × Point → Sample) :
    Nat → List Nat → Finset (Point × Point)
  | 0, _ => ∅
  | remaining + 1, history =>
      proposedInputs (frames history) (keys history) ∪
        queryPairs frames keys outputs remaining
          (history ++ [
            (hostIndex (frames history) (keys history) outputs).val])

theorem host_trace_eq_of_query_agreement
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (first second : Point × Point → Sample)
    (remaining : Nat) (history : List Nat)
    (agree : ∀ input ∈ queryPairs frames keys first remaining history,
      first input = second input) :
    hostTrace frames keys first remaining history =
      hostTrace frames keys second remaining history := by
  induction remaining generalizing history with
  | zero => rfl
  | succ previous ih =>
      let head := hostIndex (frames history) (keys history) first
      have headAgree : ∀ input ∈
          proposedInputs (frames history) (keys history),
          first input = second input := by
        intro input member
        exact agree input (Finset.mem_union_left _ member)
      have sameHead : head =
          hostIndex (frames history) (keys history) second :=
        host_index_eq_of_proposed_agreement
          (frames history) (keys history) first second headAgree
      have tailAgree : ∀ input ∈
          queryPairs frames keys first previous
            (history ++ [head.val]), first input = second input := by
        intro input member
        exact agree input (Finset.mem_union_right _ member)
      have tail := ih (history ++ [head.val]) tailAgree
      simpa only [hostTrace, head, sameHead] using
        congrArg (List.cons head.val) tail

theorem query_pairs_subset_history_pairs
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (outputs : Point × Point → Sample)
    (remaining : Nat) (history : List Nat) :
    queryPairs frames keys outputs remaining history ⊆
      historyPairs frames keys
        (history ++ hostTrace frames keys outputs remaining history) := by
  classical
  induction remaining generalizing history with
  | zero => simp [queryPairs]
  | succ previous ih =>
      let head := hostIndex (frames history) (keys history) outputs
      let tail := hostTrace frames keys outputs previous
        (history ++ [head.val])
      have headSubset : proposedInputs (frames history) (keys history) ⊆
          historyPairs frames keys (history ++ (head.val :: tail)) := by
        have included := past_trial_pairs_in_history frames keys
          (history ++ (head.val :: tail)) history.length (by simp)
        simpa [List.take_append] using included
      have tailSubset :
          queryPairs frames keys outputs previous
            (history ++ [head.val]) ⊆
          historyPairs frames keys (history ++ (head.val :: tail)) := by
        simpa only [List.append_assoc, List.singleton_append] using
          ih (history ++ [head.val])
      intro pair member
      have split : pair ∈ proposedInputs (frames history) (keys history) ∪
          queryPairs frames keys outputs previous
            (history ++ [head.val]) := by
        simpa only [queryPairs, head] using member
      rcases Finset.mem_union.mp split with inHead | inTail
      · simpa only [hostTrace, head, tail] using headSubset inHead
      · simpa only [hostTrace, head, tail] using tailSubset inTail

theorem fixed_trace_event_determined_by_global_prior
    (frames : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (stage : Fin 123) (targetHistory : List Nat)
    (remaining : Nat) :
    ∀ first second : Point × Point → Sample,
      (∀ input ∈ globalPrior frames keys completed stage targetHistory,
        first input = second input) →
      (hostTrace (frames stage) (keys stage) first remaining [] =
          targetHistory ↔
        hostTrace (frames stage) (keys stage) second remaining [] =
          targetHistory) := by
  intro first second agree
  constructor
  · intro firstTrace
    have querySubset :
        queryPairs (frames stage) (keys stage) first remaining [] ⊆
          globalPrior frames keys completed stage targetHistory := by
      intro input queried
      have inHistory : input ∈ historyPairs (frames stage) (keys stage)
          targetHistory := by
        simpa only [List.nil_append, firstTrace] using
          (query_pairs_subset_history_pairs (frames stage) (keys stage)
            first remaining [] queried)
      exact current_stage_pairs_in_global frames keys completed
        stage targetHistory inHistory
    have same := host_trace_eq_of_query_agreement
      (frames stage) (keys stage) first second remaining []
      (fun input queried => agree input (querySubset queried))
    exact same.symm.trans firstTrace
  · intro secondTrace
    have querySubset :
        queryPairs (frames stage) (keys stage) second remaining [] ⊆
          globalPrior frames keys completed stage targetHistory := by
      intro input queried
      have inHistory : input ∈ historyPairs (frames stage) (keys stage)
          targetHistory := by
        simpa only [List.nil_append, secondTrace] using
          (query_pairs_subset_history_pairs (frames stage) (keys stage)
            second remaining [] queried)
      exact current_stage_pairs_in_global frames keys completed
        stage targetHistory inHistory
    have same := host_trace_eq_of_query_agreement
      (frames stage) (keys stage) second first remaining []
      (fun input queried => (agree input (querySubset queried)).symm)
    exact same.symm.trans secondTrace

theorem fixed_trace_event_determined_by_frame_prior
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage)
    (stage : Fin 123) (targetHistory : List Nat)
    (historyBound : targetHistory.length ≤
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage) :
    let frames := globalFrames templates keys completed completedBound
    ∀ first second : Point × Point → Sample,
      (∀ input ∈ (frames stage targetHistory).prior,
        first input = second input) →
      (hostTrace (frames stage) (keys stage) first
          targetHistory.length [] = targetHistory ↔
        hostTrace (frames stage) (keys stage) second
          targetHistory.length [] = targetHistory) := by
  intro frames first second agree
  apply fixed_trace_event_determined_by_global_prior frames keys
    completed stage targetHistory targetHistory.length first second
  intro input inPrior
  apply agree input
  rw [global_frames_prior_self templates keys completed
    completedBound stage targetHistory historyBound]
  exact inPrior

end Cryptopals.Fault66HostTraceQueryInvariance
