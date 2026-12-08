import Fault66FreshFunctionFibers
import Fault66FreshGoodFunctionMass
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
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66IdealPerPointNumerics

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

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

end Cryptopals.Fault66CurveFreshFunctionLaw
