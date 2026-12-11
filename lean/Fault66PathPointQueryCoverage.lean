import Fault66ProposedObservationInvariance

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Every point on a constructed indexed path comes from one strict prefix
of that path. Its candidate's conservative proposed input set is therefore
contained in the path's recorded history-pair set. Agreement on that set
fixes the classifier and victim observation for every path point. -/
namespace Cryptopals.Fault66PathPointQueryCoverage

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66ProposedObservationInvariance
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample

theorem host_path_point_has_prefix
    (keys : List Nat → Fin (order - 1))
    (history path : List Nat) (point : Point)
    (member : point ∈ pathPoints (hostPoint keys) history path) :
    ∃ index : Nat, index < path.length ∧
      point = scalarPoint (keys (history ++ path.take index)) := by
  induction path generalizing history with
  | nil => simp [pathPoints] at member
  | cons chosen rest ih =>
      simp only [pathPoints, List.mem_cons] at member
      rcases member with here | later
      · refine ⟨0, by simp, ?_⟩
        subst point
        simp [hostPoint]
      · obtain ⟨index, inside, pointEq⟩ :=
          ih (history ++ [chosen]) later
        refine ⟨index + 1, by simp; omega, ?_⟩
        simpa [List.take_succ_cons, List.append_assoc] using pointEq

theorem host_path_point_query_covered
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (path : List Nat) (point : Point)
    (member : point ∈ pathPoints (hostPoint keys) [] path) :
    ∃ index : Nat, index < path.length ∧
      point = scalarPoint (keys (path.take index)) ∧
      proposedInputs (frames (path.take index))
        (keys (path.take index)) ⊆ historyPairs frames keys path := by
  obtain ⟨index, inside, pointEq⟩ :=
    host_path_point_has_prefix keys [] path point member
  refine ⟨index, inside, by simpa using pointEq, ?_⟩
  exact past_trial_pairs_in_history frames keys path index inside

theorem host_path_observations_eq_of_history_pairs
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (path : List Nat) (known full : List Bool)
    (knownEq : ∀ history, (frames history).known = known)
    (fullEq : ∀ history, fullBits (frames history) = full)
    (first second : World)
    (agree : ∀ input ∈ historyPairs frames keys path,
      first input = second input)
    (point : Point)
    (member : point ∈ pathPoints (hostPoint keys) [] path) :
    classify (faultOf first) point known =
        classify (faultOf second) point known ∧
      oracle (faultOf first) point point full =
        oracle (faultOf second) point point full := by
  obtain ⟨index, _, pointEq, covered⟩ :=
    host_path_point_query_covered frames keys path point member
  let frame := frames (path.take index)
  let key := keys (path.take index)
  have localAgree : ∀ input ∈ proposedInputs frame key,
      first input = second input := by
    intro input inCandidate
    exact agree input (covered inCandidate)
  have classifier := classifier_observation_eq_of_proposed_agreement
    frame key first second localAgree
  have victim := victim_observation_eq_of_proposed_agreement
    frame key first second localAgree
  constructor
  · simpa only [knownEq (path.take index), pointEq, frame, key] using
      classifier
  · simpa only [fullEq (path.take index), pointEq, frame, key] using
      victim

end Cryptopals.Fault66PathPointQueryCoverage
