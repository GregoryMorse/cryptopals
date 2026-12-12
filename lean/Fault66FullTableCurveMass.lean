import Fault66FullTableKeyWeight
import FiniteWeightedTwoLossFraction
import Fault66CurvePriorStateMixture

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000
set_option maxHeartbeats 1000000

/-! Lift the full raw-table two-loss count to the actual curve's
key-dependent finite ideal-output fibers. -/
namespace Cryptopals.Fault66FullTableCurveMass

open Cryptopals.ConcreteCurve
open Cryptopals.FiniteWeightedTwoLossFraction
open Cryptopals.Fault66FullTableRoom
open Cryptopals.Fault66FullTableKeyWeight
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66ScalarSamplerChoice
open Cryptopals.Fault66UniformScalarSampler
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66FullWorldFiberLift
open Cryptopals.Fault66CurveMeasuredJointSource
open Cryptopals.Fault66JointTableMeasure
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Sample

noncomputable local instance : Fintype Point := Fintype.ofFinite _

theorem full_table_curve_fiber_bound
    (frame : SourceFrame) (Event : World → Prop)
    (determined : ∀ first second : World,
      (∀ input ∈ frame.prior, first input = second input) →
      (Event first ↔ Event second))
    (eventNonempty : Nonempty (EventFunctions Event)) :
    (2 * half) ^ 256 * (eventWorlds Event).card ≤
      4097 * (liftedFreshGood frame Event).card := by
  classical
  let selected := (Finset.univ : Finset (Fin scalarBound)).filter
    (fun key => key ∉ priorCollisions frame)
  let anchor : Fin scalarBound := ⟨0, by decide⟩
  have keyPositive : 0 < Fintype.card (Fin scalarBound) := by
    simp only [Fintype.card_fin]
    decide
  have collisionCap :
      (priorCollisions frame).card ≤
        allocatedTrials * callsPerTrial * callsPerTrial := by
    let tests :=
      (Cryptopals.Fault66SourcePairEnvelope.proposedPairs
        frame.known (fullBits frame)).toFinset
    have pairRange : ∀ pair ∈ tests,
        0 < pair.1 ∧ pair.1 < order := by
      intro pair member
      exact Cryptopals.Fault66SourcePairEnvelope.proposed_pair_left_range
        frame.known (fullBits frame) frame.knownLength frame.canonical
        pair (by simpa [tests] using member)
    have testsCap : tests.card ≤ callsPerTrial :=
      Cryptopals.Fault66SourcePairEnvelope.proposed_pair_card_cap
        frame.known (fullBits frame)
        frame.knownLength frame.fullLength
    have same : priorCollisions frame =
        Cryptopals.Fault66AdaptiveFreshnessMath.collisions
          tests frame.prior inputPair := rfl
    rw [same]
    exact source_shape_collision_cap tests frame.prior pairRange
      testsCap frame.priorCap
  have keyRoom :
      8194 * (priorCollisions frame).card ≤
        Fintype.card (Fin scalarBound) := by
    rw [Fintype.card_fin]
    have totalEq : scalarBound = order - 1 := rfl
    rw [totalEq]
    exact (Nat.mul_le_mul_left 8194 collisionCap).trans
      collision_room_8194
  have tableRoom := rejected_table_room_8194
  have weightCount :
      (2 * half) ^ 256 -
          (Cryptopals.Rsa39GeneralSampler.rawUpperRejectedTable
            1 half scalarBound).card =
        Fintype.card (Fin scalarBound) * (keyTables anchor).card := by
    rw [Fintype.card_fin]
    exact full_table_key_weight anchor
  have goodLower (key : Fin scalarBound)
      (fresh : key ∉ priorCollisions frame) :
      (eventWorlds Event).card ≤
        4096 * (candidateGoodWorlds frame Event key).card := by
    have ratio := source_adaptive_fresh_good_at_least_one_in_4096
      frame key fresh Event determined eventNonempty
    rw [← candidate_good_worlds_card frame Event key] at ratio
    change (1 : ℚ) / 4096 ≤
      (candidateGoodWorlds frame Event key).card /
        (Fintype.card {world : World // Event world}) at ratio
    rw [← event_worlds_card Event] at ratio
    have eventPositive : (0 : ℚ) < (eventWorlds Event).card := by
      rw [event_worlds_card Event]
      exact_mod_cast Fintype.card_pos_iff.mpr eventNonempty
    have rearranged := (div_le_div_iff₀
      (by norm_num : (0 : ℚ) < 4096) eventPositive).1 ratio
    have bounded : ((eventWorlds Event).card : ℚ) ≤
        4096 * (candidateGoodWorlds frame Event key).card := by
      simpa only [one_mul, mul_comm] using rearranged
    exact_mod_cast bounded
  have weighted := weighted_good_count
    (priorCollisions frame)
    ((2 * half) ^ 256)
    (Cryptopals.Rsa39GeneralSampler.rawUpperRejectedTable
      1 half scalarBound).card
    (keyTables anchor).card
    (eventWorlds Event).card
    (fun key => (candidateGoodWorlds frame Event key).card)
    keyPositive keyRoom tableRoom weightCount goodLower
  have equalWeight (key : Fin scalarBound) :
      (keyTables key).card = (keyTables anchor).card := by
    have first := accepted_key_exact_conditional_count key
    have second := accepted_key_exact_conditional_count anchor
    have same := first.trans second.symm
    have positive : 0 < scalarBound := by decide
    exact mul_left_cancel₀ (Nat.ne_of_gt positive) same
  have sumEq :
      (∑ key ∈ selected,
          (keyTables anchor).card *
            (candidateGoodWorlds frame Event key).card) =
        (freshGood frame Event).card := by
    have goodEq : freshGood frame Event =
        jointEvent selected (candidateGoodWorlds frame Event) := by rfl
    rw [goodEq]
    calc
      (∑ key ∈ selected,
          (keyTables anchor).card *
            (candidateGoodWorlds frame Event key).card) =
          ∑ key ∈ selected,
            (keyTables key).card *
              (candidateGoodWorlds frame Event key).card := by
        apply Finset.sum_congr rfl
        intro key _
        rw [equalWeight key]
      _ = (jointEvent selected
          (candidateGoodWorlds frame Event)).card :=
        (joint_event_card selected
          (candidateGoodWorlds frame Event)).symm
  calc
    (2 * half) ^ 256 * (eventWorlds Event).card ≤
        4097 * (∑ key ∈ selected,
          (keyTables anchor).card *
            (candidateGoodWorlds frame Event key).card) := weighted
    _ = 4097 * (freshGood frame Event).card := by rw [sumEq]
    _ = 4097 * (liftedFreshGood frame Event).card := by
      rw [lifted_fresh_good_card]

end Cryptopals.Fault66FullTableCurveMass
