import Fault66FreshFunctionFibers
import Fault66FreshGoodFunctionMass
import Fault66AdaptiveFreshEvent
import Fault66FreshKeyMixture
import Fault66AcceptedTableMixture
import Fault66HostTraceQueryInvariance
import Fault66SourceTrialBridge
import Fault66JointSourceTrialMass
import MathlibCurveOrder
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000

/-! A candidate scalar outside the certified collision set uses only new
curve-point-pair inputs in its required clear/target assignment. The finite
uniform-function fiber fraction then applies on exactly that source-shaped
pair set. This is an ideal random-function count, not a SHA-256 law. -/
namespace Cryptopals.Fault66CurveFreshFunctionLaw

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66AdaptiveFreshnessMath
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66JointSourceTrialMass
open Cryptopals.Fault66ActualPairOutcomeCount
open Cryptopals.Fault66FreshFunctionFibers
open Cryptopals.Fault66FreshGoodFunctionMass
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66FreshKeyMixture
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66IdealPerPointNumerics

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Sample

noncomputable local instance : Fintype Point := Fintype.ofFinite _

private noncomputable def candidateInputs (frame : SourceFrame)
    (key : Fin (order - 1)) : Finset (Point × Point) :=
  insert (targetInput frame.known frame.targeted key)
    (clearInputs frame.known (fullBits frame) frame.targeted key)

private def candidateGood (frame : SourceFrame)
    (key : Fin (order - 1))
    (outputs : candidateInputs frame key → Sample) : Prop :=
  outputs ⟨targetInput frame.known frame.targeted key,
      Finset.mem_insert_self _ _⟩ = 0 ∧
    ∀ pair : ClearInput
        (clearInputs frame.known (fullBits frame) frame.targeted key),
      outputs ⟨pair.val, Finset.mem_insert_of_mem pair.property⟩ ≠ 0

theorem candidate_inputs_fresh
    (frame : SourceFrame) (key : Fin (order - 1))
    (fresh : key ∉ priorCollisions frame) :
    Disjoint frame.prior (candidateInputs frame key) := by
  let tests := (proposedPairs frame.known (fullBits frame)).toFinset
  have testFresh (test : Nat × Nat) (member : test ∈ tests) :
      inputPair test key ∉ frame.prior := by
    intro hit
    apply fresh
    change key ∈ collisions tests frame.prior inputPair
    simp only [collisions, Finset.mem_filter, Finset.mem_univ, true_and]
    exact ⟨test, member, hit⟩
  apply Finset.disjoint_left.mpr
  intro pair priorMember candidateMember
  rcases Finset.mem_insert.mp candidateMember with targetEq | clearMember
  · have targetMember :
        targetedPair (Cryptopals.FaultOracle.coefficient 1 frame.known)
          frame.targeted ∈ tests :=
      targeted_pair_in_proposed frame.known (fullBits frame)
        frame.targeted
    have targetPrior : targetInput frame.known frame.targeted key ∈
        frame.prior := targetEq ▸ priorMember
    exact testFresh _ targetMember targetPrior
  · obtain ⟨test, testClear, equal⟩ :=
      Finset.mem_image.mp clearMember
    have testMember : test ∈ tests :=
      required_clear_subset_proposed frame.known (fullBits frame)
        frame.targeted testClear
    apply testFresh test testMember
    exact equal ▸ priorMember

theorem source_fresh_assignment_fraction
    (frame : SourceFrame) (key : Fin (order - 1))
    (fresh : key ∉ priorCollisions frame)
    (knownOutputs : Point × Point → Sample)
    (assignment : candidateInputs frame key → Sample) :
    (Fintype.card
      (Fiber frame.prior (candidateInputs frame key)
        knownOutputs assignment) : ℚ) /
        Fintype.card (PastFiber frame.prior knownOutputs) =
      (1 : ℚ) / Fintype.card (candidateInputs frame key → Sample) := by
  exact fresh_assignment_fraction frame.prior (candidateInputs frame key)
    knownOutputs (candidate_inputs_fresh frame key fresh) assignment

theorem source_fresh_good_fraction
    (frame : SourceFrame) (key : Fin (order - 1))
    (fresh : key ∉ priorCollisions frame)
    (knownOutputs : Point × Point → Sample) :
    (Fintype.card
      (GoodPastFunctions frame.prior (candidateInputs frame key)
        knownOutputs (candidateGood frame key)) : ℚ) /
        Fintype.card (PastFiber frame.prior knownOutputs) =
      (idealSuccessMass
        (clearCoefficients frame.known (fullBits frame)
          frame.targeted).card : ℚ) /
        idealTotalMass
          (clearCoefficients frame.known (fullBits frame)
            frame.targeted).card := by
  classical
  have generic := good_past_fraction frame.prior
    (candidateInputs frame key) knownOutputs (candidateGood frame key)
    (candidate_inputs_fresh frame key fresh)
    (fun _ => 0)
  have curveCounts :=
    Cryptopals.Fault66SourceOutcomeMass.source_curve_pair_assignment_count
      key frame.known frame.later frame.actual frame.targeted frame.next
      frame.different frame.knownLength frame.canonical
  change Fintype.card
      (GoodPairAssignment
        (clearInputs frame.known (fullBits frame) frame.targeted key)
        (targetInput frame.known frame.targeted key)) =
        idealSuccessMass
          (clearCoefficients frame.known (fullBits frame)
            frame.targeted).card ∧
    Fintype.card
      (PairInput
        (clearInputs frame.known (fullBits frame) frame.targeted key)
        (targetInput frame.known frame.targeted key) → Sample) =
        idealTotalMass
          (clearCoefficients frame.known (fullBits frame)
            frame.targeted).card at curveCounts
  have goodCard :
      Fintype.card {assignment : candidateInputs frame key → Sample //
        candidateGood frame key assignment} =
      Fintype.card (GoodPairAssignment
        (clearInputs frame.known (fullBits frame) frame.targeted key)
        (targetInput frame.known frame.targeted key)) :=
    Fintype.card_congr (Equiv.refl _)
  have totalCard :
      Fintype.card (candidateInputs frame key → Sample) =
      Fintype.card (PairInput
        (clearInputs frame.known (fullBits frame) frame.targeted key)
        (targetInput frame.known frame.targeted key) → Sample) :=
    Fintype.card_congr (Equiv.refl _)
  rw [goodCard, totalCard, curveCounts.1, curveCounts.2] at generic
  exact generic

theorem source_fresh_good_at_least_one_in_4096
    (frame : SourceFrame) (key : Fin (order - 1))
    (fresh : key ∉ priorCollisions frame)
    (knownOutputs : Point × Point → Sample) :
    (1 : ℚ) / 4096 ≤
      (Fintype.card
        (GoodPastFunctions frame.prior (candidateInputs frame key)
          knownOutputs (candidateGood frame key)) : ℚ) /
        Fintype.card (PastFiber frame.prior knownOutputs) := by
  let safe :=
    (clearCoefficients frame.known (fullBits frame) frame.targeted).card
  have safeCap : safe ≤ 264 := by
    simpa only [safe, clearCoefficients] using
      required_clear_card_cap frame.known (fullBits frame)
        frame.targeted frame.fullLength
  have numeric := ideal_fraction_at_least_one_in_4096 safe safeCap
  have totalPositive : (0 : ℚ) < idealTotalMass safe := by
    unfold idealTotalMass
    positivity
  have idealBound : (1 : ℚ) / 4096 ≤
      (idealSuccessMass safe : ℚ) / idealTotalMass safe := by
    apply (div_le_div_iff₀ (by norm_num : (0 : ℚ) < 4096)
      totalPositive).2
    simp only [one_mul]
    have numericQ : (idealTotalMass safe : ℚ) ≤
        4096 * idealSuccessMass safe := by
      exact_mod_cast numeric
    simpa only [mul_comm] using numericQ
  rw [source_fresh_good_fraction frame key fresh knownOutputs]
  exact idealBound

theorem source_adaptive_fresh_good_fraction
    (frame : SourceFrame) (key : Fin (order - 1))
    (fresh : key ∉ priorCollisions frame)
    (Event : (Point × Point → Sample) → Prop)
    (determined : ∀ first second,
      (∀ input ∈ frame.prior, first input = second input) →
      (Event first ↔ Event second))
    (eventNonempty : Nonempty (EventFunctions Event)) :
    (Fintype.card
      (GoodEventFunctions (candidateInputs frame key) Event
        (candidateGood frame key)) : ℚ) /
        Fintype.card (EventFunctions Event) =
      (idealSuccessMass
        (clearCoefficients frame.known (fullBits frame)
          frame.targeted).card : ℚ) /
        idealTotalMass
          (clearCoefficients frame.known (fullBits frame)
            frame.targeted).card := by
  have separate := candidate_inputs_fresh frame key fresh
  have invariant := prior_determined_is_fresh_invariant
    frame.prior (candidateInputs frame key) Event separate determined
  calc
    _ = (Fintype.card
        {assignment : candidateInputs frame key → Sample //
          candidateGood frame key assignment} : ℚ) /
          Fintype.card (candidateInputs frame key → Sample) :=
      good_event_fraction (candidateInputs frame key) Event
        (candidateGood frame key) (fun _ => 0) invariant eventNonempty
    _ = (Fintype.card
        (GoodPastFunctions frame.prior (candidateInputs frame key)
          (fun _ : Point × Point => (0 : Sample))
          (candidateGood frame key)) : ℚ) /
          Fintype.card (PastFiber frame.prior
            (fun _ : Point × Point => (0 : Sample))) := by
      exact (good_past_fraction frame.prior (candidateInputs frame key)
        (fun _ => 0) (candidateGood frame key) separate
        (fun _ => 0)).symm
    _ = _ := source_fresh_good_fraction frame key fresh (fun _ => 0)

theorem source_adaptive_fresh_good_at_least_one_in_4096
    (frame : SourceFrame) (key : Fin (order - 1))
    (fresh : key ∉ priorCollisions frame)
    (Event : (Point × Point → Sample) → Prop)
    (determined : ∀ first second,
      (∀ input ∈ frame.prior, first input = second input) →
      (Event first ↔ Event second))
    (eventNonempty : Nonempty (EventFunctions Event)) :
    (1 : ℚ) / 4096 ≤
      (Fintype.card
        (GoodEventFunctions (candidateInputs frame key) Event
          (candidateGood frame key)) : ℚ) /
          Fintype.card (EventFunctions Event) := by
  have ratio := source_adaptive_fresh_good_fraction frame key fresh
    Event determined eventNonempty
  have fixed := source_fresh_good_at_least_one_in_4096
    frame key fresh (fun _ => 0)
  rw [source_fresh_good_fraction frame key fresh (fun _ => 0)] at fixed
  rw [ratio]
  exact fixed

theorem source_adaptive_fresh_key_average_at_least_one_in_4097
    (frame : SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    (determined : ∀ first second,
      (∀ input ∈ frame.prior, first input = second input) →
      (Event first ↔ Event second))
    (eventNonempty : Nonempty (EventFunctions Event)) :
    (1 : ℚ) / 4097 ≤
      (∑ key ∈ (Finset.univ : Finset (Fin (order - 1))).filter
        (fun key => key ∉ priorCollisions frame),
        (Fintype.card
          (GoodEventFunctions (candidateInputs frame key) Event
            (candidateGood frame key)) : ℚ) /
          Fintype.card (EventFunctions Event)) / (order - 1 : Nat) := by
  classical
  let tests := (proposedPairs frame.known (fullBits frame)).toFinset
  have pairRange : ∀ pair ∈ tests,
      0 < pair.1 ∧ pair.1 < order := by
    intro pair membership
    exact proposed_pair_left_range frame.known (fullBits frame)
      frame.knownLength frame.canonical pair (by simpa [tests] using membership)
  have testsCap : tests.card ≤ callsPerTrial :=
    proposed_pair_card_cap frame.known (fullBits frame)
      frame.knownLength frame.fullLength
  have collisionCap := source_shape_collision_cap tests frame.prior
    pairRange testsCap frame.priorCap
  have room : 4097 * (priorCollisions frame).card ≤ order - 1 := by
    have same : priorCollisions frame =
        Cryptopals.Fault66AdaptiveFreshnessMath.collisions
          tests frame.prior inputPair := rfl
    rw [same]
    exact (Nat.mul_le_mul_left 4097 collisionCap).trans
      all_history_collision_room
  have positive : 0 < Fintype.card (Fin (order - 1)) := by
    simp only [Fintype.card_fin]
    decide
  have room' : 4097 * (priorCollisions frame).card ≤
      Fintype.card (Fin (order - 1)) := by
    simpa only [Fintype.card_fin] using room
  let mass : Fin (order - 1) → ℚ := fun key =>
    (Fintype.card
      (GoodEventFunctions (candidateInputs frame key) Event
        (candidateGood frame key)) : ℚ) /
      Fintype.card (EventFunctions Event)
  have massLower : ∀ key, key ∉ priorCollisions frame →
      (1 : ℚ) / 4096 ≤ mass key := by
    intro key fresh
    exact source_adaptive_fresh_good_at_least_one_in_4096
      frame key fresh Event determined eventNonempty
  have average := fresh_key_average_at_least_one_in_4097
    (Key := Fin (order - 1)) (priorCollisions frame)
    room' positive mass massLower
  simpa only [mass, Fintype.card_fin] using average

/-- Conditioning a uniform 256-word rejection table on acceptance gives
the same fresh-output lower bound as averaging over uniform nonzero scalars.
The reached-history event may depend on all previously exposed outputs. -/
theorem source_adaptive_accepted_table_good_at_least_one_in_4097
    (frame : SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    (determined : ∀ first second,
      (∀ input ∈ frame.prior, first input = second input) →
      (Event first ↔ Event second))
    (eventNonempty : Nonempty (EventFunctions Event)) :
    (1 : ℚ) / 4097 ≤
      (∑ key ∈ (Finset.univ : Finset (Fin (order - 1))).filter
        (fun key => key ∉ priorCollisions frame),
        (Cryptopals.Fault66AcceptedTableMixture.keyTables key).card *
          ((Fintype.card
            (GoodEventFunctions (candidateInputs frame key) Event
              (candidateGood frame key)) : ℚ) /
            Fintype.card (EventFunctions Event))) /
        Cryptopals.Fault66AcceptedTableMixture.successfulTables.card := by
  let mass : Fin (order - 1) → ℚ := fun key =>
    (Fintype.card
      (GoodEventFunctions (candidateInputs frame key) Event
        (candidateGood frame key)) : ℚ) /
      Fintype.card (EventFunctions Event)
  let fresh := (Finset.univ : Finset (Fin (order - 1))).filter
    (fun key => key ∉ priorCollisions frame)
  have average : (1 : ℚ) / 4097 ≤
      (∑ key ∈ fresh, mass key) / (order - 1 : Nat) := by
    simpa only [fresh, mass] using
      source_adaptive_fresh_key_average_at_least_one_in_4097
        frame Event determined eventNonempty
  have tableAverage :=
    Cryptopals.Fault66AcceptedTableMixture.accepted_table_preserves_average
      fresh mass
  calc
    (1 : ℚ) / 4097 ≤ (∑ key ∈ fresh, mass key) / (order - 1 : Nat) := average
    _ = _ := by
      exact tableAverage.symm

/-- At any realized bounded trace, the next ideal candidate retains the
accepted-table fresh-success rate. The trace event is determined by the
self-consistent global prior field, rather than supplied as an abstract
unverified conditioning event. -/
theorem source_reached_trace_accepted_table_good_at_least_one_in_4097
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage)
    (stage : Fin 123) (history : List Nat)
    (historyBound : history.length ≤
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage)
    (reachable : ∃ outputs : Point × Point → Sample,
      Cryptopals.Fault66DirectConstructedTrace.hostTrace
        ((Cryptopals.Fault66GlobalPriorFrames.globalFrames
          templates keys completed completedBound) stage)
        (keys stage) outputs history.length [] = history) :
    let frames := Cryptopals.Fault66GlobalPriorFrames.globalFrames
      templates keys completed completedBound
    let frame := frames stage history
    let Event : (Point × Point → Sample) → Prop := fun outputs =>
      Cryptopals.Fault66DirectConstructedTrace.hostTrace
        (frames stage) (keys stage) outputs history.length [] = history
    (1 : ℚ) / 4097 ≤
      (∑ key ∈ (Finset.univ : Finset (Fin (order - 1))).filter
        (fun key => key ∉ priorCollisions frame),
        (Cryptopals.Fault66AcceptedTableMixture.keyTables key).card *
          ((Fintype.card
            (GoodEventFunctions (candidateInputs frame key) Event
              (candidateGood frame key)) : ℚ) /
            Fintype.card (EventFunctions Event))) /
        Cryptopals.Fault66AcceptedTableMixture.successfulTables.card := by
  intro frames frame Event
  have determined : ∀ first second : Point × Point → Sample,
      (∀ input ∈ frame.prior, first input = second input) →
      (Event first ↔ Event second) :=
    Cryptopals.Fault66HostTraceQueryInvariance.fixed_trace_event_determined_by_frame_prior
        templates keys completed completedBound stage history historyBound
  have eventNonempty : Nonempty (EventFunctions Event) := by
    obtain ⟨outputs, matched⟩ := reachable
    exact ⟨⟨outputs, matched⟩⟩
  exact source_adaptive_accepted_table_good_at_least_one_in_4097
    frame Event determined eventNonempty

noncomputable def candidateGoodWorlds
    (frame : SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    (key : Fin (order - 1)) :
    Finset (EventFunctions Event) := by
  classical
  exact Finset.univ.filter (fun world =>
    candidateGood frame key
      (fun input => world.val input.val))

theorem candidate_good_worlds_card
    (frame : SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    (key : Fin (order - 1)) :
    (candidateGoodWorlds frame Event key).card =
      Fintype.card
        (GoodEventFunctions (candidateInputs frame key) Event
          (candidateGood frame key)) := by
  classical
  simp only [candidateGoodWorlds, GoodEventFunctions,
    Fintype.card_subtype]

attribute [local irreducible] Finset.univ

theorem candidate_good_world_assignment
    (frame : SourceFrame) (Event : World → Prop)
    (key : Fin (order - 1))
    (world : EventFunctions Event)
    (member : world ∈ candidateGoodWorlds frame Event key) :
    ∃ assignment : GoodPairAssignment
        (clearInputs frame.known (fullBits frame) frame.targeted key)
        (targetInput frame.known frame.targeted key),
      assignment.val = fun input => world.val input.val := by
  classical
  have good : candidateGood frame key
      (fun input => world.val input.val) := by
    change world ∈ (Finset.univ : Finset (EventFunctions Event)).filter
      (fun candidate => candidateGood frame key
        (fun input => candidate.val input.val)) at member
    exact (Finset.mem_filter.mp member).2
  refine ⟨⟨fun input => world.val input.val, ?_⟩, rfl⟩
  exact good

end Cryptopals.Fault66CurveFreshFunctionLaw
