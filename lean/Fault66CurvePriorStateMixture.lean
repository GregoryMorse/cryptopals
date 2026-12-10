import Fault66CurveMeasuredJointSource
import Fault66FullWorldFiberLift

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000
set_option linter.style.haveILetI false

/-! Assemble the curve's accepted-table good-event count on one shared
six-bit output function, allowing a finite family of prior table states.
The host trace and deterministic SHA source identification are separate. -/
namespace Cryptopals.Fault66CurvePriorStateMixture


attribute [local irreducible] Finset.univ

open MeasureTheory ProbabilityTheory
open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66CurveMeasuredJointSource
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66JointTableMeasure
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66FullWorldFiberLift
open Cryptopals.Fault66AdaptiveJointSourceLaw

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

noncomputable def freshGood (frame : SourceFrame)
    (Event : World → Prop) :
    Finset (RawTable × EventFunctions Event) := by
  classical
  let selected := (Finset.univ : Finset (Fin (order - 1))).filter
    (fun key => key ∉ priorCollisions frame)
  exact jointEvent selected (candidateGoodWorlds frame Event)

noncomputable def liftedFreshGood (frame : SourceFrame)
    (Event : World → Prop) : Finset (RawTable × World) := by
  classical
  exact eventFunctionLift Event (freshGood frame Event)

theorem fresh_good_member (frame : SourceFrame)
    (Event : World → Prop)
    (table : RawTable)
    (world : EventFunctions Event)
    (member : (table, world) ∈ freshGood frame Event) :
    ∃ key : Fin (order - 1),
      key ∉ priorCollisions frame ∧
        table ∈ keyTables key ∧
          world ∈ candidateGoodWorlds frame Event key := by
  classical
  unfold freshGood at member
  obtain ⟨key, selected, keyTable, keyWorld⟩ :=
    joint_event_member _ _ table world member
  have fresh : key ∉ priorCollisions frame :=
    ((@Finset.mem_filter (Fin (order - 1))
      (fun candidate => candidate ∉ priorCollisions frame)
      (fun _ => instDecidableNot)
      (Finset.univ) key).mp selected).2
  exact ⟨key, fresh, keyTable, keyWorld⟩

theorem lifted_fresh_good_card (frame : SourceFrame)
    (Event : World → Prop) :
    (liftedFreshGood frame Event).card =
      (freshGood frame Event).card := by
  exact event_function_lift_card Event (freshGood frame Event)

theorem fresh_good_subset (frame : SourceFrame)
    (Event : World → Prop) :
    freshGood frame Event ⊆
      successfulTables.product
        (Finset.univ : Finset (EventFunctions Event)) := by
  classical
  unfold freshGood
  exact joint_event_subset_base _ _

theorem lifted_fresh_good_subset (frame : SourceFrame)
    (Event : World → Prop) :
    liftedFreshGood frame Event ⊆
      successfulTables.product (eventWorlds Event) := by
  classical
  exact event_function_lift_subset Event successfulTables
    (freshGood frame Event) (fresh_good_subset frame Event)

theorem local_curve_fiber_bound
    (frame : SourceFrame) (Event : World → Prop)
    (determined : ∀ first second : World,
      (∀ input ∈ frame.prior, first input = second input) →
      (Event first ↔ Event second))
    (eventNonempty : Nonempty (EventFunctions Event)) :
    successfulTables.card * (eventWorlds Event).card ≤
      4097 * (liftedFreshGood frame Event).card := by
  classical
  let selected := (Finset.univ : Finset (Fin (order - 1))).filter
    (fun key => key ∉ priorCollisions frame)
  let goodWorlds := candidateGoodWorlds frame Event
  let good := jointEvent selected goodWorlds
  have sourceQ := source_adaptive_accepted_table_good_at_least_one_in_4097
    frame Event determined eventNonempty
  have sourceQ' : (1 : ℚ) / 4097 ≤
      (∑ key ∈ selected,
        (keyTables key).card *
          (((goodWorlds key).card : ℚ) /
            Fintype.card (EventFunctions Event))) /
        successfulTables.card := by
    simpa only [selected, goodWorlds,
      candidate_good_worlds_card] using sourceQ
  have counted :=
    Cryptopals.Fault66FiniteProductMeasure.weighted_fraction_eq_joint_count
      selected (fun key => (keyTables key).card)
      (fun key => (goodWorlds key).card)
      successfulTables.card (Fintype.card (EventFunctions Event))
  have ratio : (1 : ℚ) / 4097 ≤
      (good.card : ℚ) /
        (successfulTables.card * Fintype.card (EventFunctions Event)) := by
    calc
      (1 : ℚ) / 4097 ≤
          (∑ key ∈ selected,
            (keyTables key).card *
              (((goodWorlds key).card : ℚ) /
                Fintype.card (EventFunctions Event))) /
            successfulTables.card := sourceQ'
      _ = ((∑ key ∈ selected,
          (keyTables key).card * (goodWorlds key).card : Nat) : ℚ) /
          (successfulTables.card * Fintype.card (EventFunctions Event)) :=
        counted
      _ = (good.card : ℚ) /
          (successfulTables.card * Fintype.card (EventFunctions Event)) := by
        rw [joint_event_card selected goodWorlds]
        rfl
  have acceptedPositive : 0 < successfulTables.card :=
    successful_tables_positive
  have eventPositive : 0 < Fintype.card (EventFunctions Event) :=
    Fintype.card_pos_iff.mpr eventNonempty
  have denominatorPositive :
      (0 : ℚ) < successfulTables.card *
        Fintype.card (EventFunctions Event) := by
    exact_mod_cast Nat.mul_pos acceptedPositive eventPositive
  have boundQ :
      (successfulTables.card * Fintype.card (EventFunctions Event) : Nat) ≤
        4097 * good.card := by
    have rearranged := (div_le_div_iff₀
      (by norm_num : (0 : ℚ) < 4097) denominatorPositive).1 ratio
    have bounded :
        ((successfulTables.card * Fintype.card
          (EventFunctions Event) : Nat) : ℚ) ≤
            4097 * (good.card : ℚ) := by
      simpa only [one_mul, Nat.cast_mul, mul_comm] using rearranged
    exact_mod_cast bounded
  calc
    successfulTables.card * (eventWorlds Event).card =
        successfulTables.card * Fintype.card (EventFunctions Event) := by
      exact congrArg (fun count => successfulTables.card * count)
        (event_worlds_card Event)
    _ ≤ 4097 * good.card := boundQ
    _ = 4097 * (liftedFreshGood frame Event).card := by
      rw [lifted_fresh_good_card]
      rfl

end Cryptopals.Fault66CurvePriorStateMixture
