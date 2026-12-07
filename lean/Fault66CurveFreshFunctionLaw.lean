import Fault66FreshFunctionFibers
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
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

noncomputable local instance : Fintype Point := Fintype.ofFinite _

private noncomputable def candidateInputs (frame : SourceFrame)
    (key : Fin (order - 1)) : Finset (Point × Point) :=
  insert (targetInput frame.known frame.targeted key)
    (clearInputs frame.known (fullBits frame) frame.targeted key)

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

end Cryptopals.Fault66CurveFreshFunctionLaw
