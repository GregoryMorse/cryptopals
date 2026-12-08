import Fault66CurveFreshFunctionLaw
import Fault66JointTableMeasure
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false

/-! Convert the curve-specific accepted-table cardinal fraction into a
measured conditional probability on the explicit finite product of an
accepted raw table and a prior-consistent ideal output function. -/
namespace Cryptopals.Fault66CurveMeasuredJointSource

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66JointTableMeasure
open Cryptopals.Fault66FiniteProductMeasure
open MeasureTheory ProbabilityTheory

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

theorem adaptive_measured_good_at_least_one_in_4097
    (frame : SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    [MeasurableSpace (RawTable × EventFunctions Event)]
    [MeasurableSingletonClass (RawTable × EventFunctions Event)]
    (determined : ∀ first second,
      (∀ input ∈ frame.prior, first input = second input) →
      (Event first ↔ Event second))
    (eventNonempty : Nonempty (EventFunctions Event)) :
    let selected := (Finset.univ : Finset (Fin (order - 1))).filter
      (fun key => key ∉ priorCollisions frame)
    let goodWorlds := candidateGoodWorlds frame Event
    let base : Finset (RawTable × EventFunctions Event) := jointBase
    let good : Finset (RawTable × EventFunctions Event) :=
      jointEvent selected goodWorlds
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑base : Set (RawTable × EventFunctions Event))).real
        (↑good : Set (RawTable × EventFunctions Event)) := by
  intro selected goodWorlds base good
  have sourceQ :=
    source_adaptive_accepted_table_good_at_least_one_in_4097
      frame Event determined eventNonempty
  have sourceQ' : (1 : ℚ) / 4097 ≤
      (∑ key ∈ selected,
        (Cryptopals.Fault66AcceptedTableMixture.keyTables key).card *
          (((goodWorlds key).card : ℚ) /
            Fintype.card (EventFunctions Event))) /
        Cryptopals.Fault66AcceptedTableMixture.successfulTables.card := by
    simpa only [selected, goodWorlds,
      candidate_good_worlds_card] using sourceQ
  have counted := weighted_fraction_eq_joint_count selected
    (fun key =>
      (Cryptopals.Fault66AcceptedTableMixture.keyTables key).card)
    (fun key => (goodWorlds key).card)
    Cryptopals.Fault66AcceptedTableMixture.successfulTables.card
    (Fintype.card (EventFunctions Event))
  have ratio : (1 : ℚ) / 4097 ≤ (good.card : ℚ) / base.card := by
    calc
      (1 : ℚ) / 4097 ≤
          (∑ key ∈ selected,
            (Cryptopals.Fault66AcceptedTableMixture.keyTables key).card *
              (((goodWorlds key).card : ℚ) /
                Fintype.card (EventFunctions Event))) /
            Cryptopals.Fault66AcceptedTableMixture.successfulTables.card :=
        sourceQ'
      _ = ((∑ key ∈ selected,
          (Cryptopals.Fault66AcceptedTableMixture.keyTables key).card *
            (goodWorlds key).card : Nat) : ℚ) /
          (Cryptopals.Fault66AcceptedTableMixture.successfulTables.card *
            Fintype.card (EventFunctions Event)) := counted
      _ = (good.card : ℚ) / base.card := by
        have goodCount : good.card =
            ∑ key ∈ selected,
              (Cryptopals.Fault66AcceptedTableMixture.keyTables key).card *
                (goodWorlds key).card :=
          joint_event_card selected goodWorlds
        have baseCount : base.card =
            Cryptopals.Fault66AcceptedTableMixture.successfulTables.card *
              Fintype.card (EventFunctions Event) := joint_base_card
        rw [goodCount, baseCount]
        simp only [Nat.cast_mul]
  have ratioReal : (1 : ℝ) / 4097 ≤
      (good.card : ℝ) / base.card := by
    simpa only [Rat.cast_div, Rat.cast_natCast, Rat.cast_one,
      Rat.cast_ofNat] using (Rat.cast_le (K := ℝ)).mpr ratio
  have subset : good ⊆ base :=
    joint_event_subset_base selected goodWorlds
  have measured :
      (uniformOn (↑base : Set (RawTable × EventFunctions Event))).real
        (↑good : Set (RawTable × EventFunctions Event)) =
          (good.card : ℝ) / base.card :=
    uniform_finset_subset base good subset
  exact measured.symm ▸ ratioReal

theorem reached_measured_good_at_least_one_in_4097
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage)
    (stage : Fin 123) (history : List Nat)
    (historyBound : history.length ≤
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage)
    (Event : (Point × Point → Sample) → Prop)
    [MeasurableSpace (RawTable × EventFunctions Event)]
    [MeasurableSingletonClass (RawTable × EventFunctions Event)]
    (eventEq : ∀ outputs,
      Event outputs ↔
        Cryptopals.Fault66DirectConstructedTrace.hostTrace
          ((Cryptopals.Fault66GlobalPriorFrames.globalFrames
            templates keys completed completedBound) stage)
          (keys stage) outputs history.length [] = history)
    (eventNonempty : Nonempty (EventFunctions Event)) :
    let frame :=
      Cryptopals.Fault66GlobalPriorFrames.globalFrames
        templates keys completed completedBound stage history
    let selected := (Finset.univ : Finset (Fin (order - 1))).filter
      (fun key => key ∉ priorCollisions frame)
    let goodWorlds := candidateGoodWorlds frame Event
    let base : Finset (RawTable × EventFunctions Event) := jointBase
    let good : Finset (RawTable × EventFunctions Event) :=
      jointEvent selected goodWorlds
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑base : Set (RawTable × EventFunctions Event))).real
        (↑good : Set (RawTable × EventFunctions Event)) := by
  intro frame selected goodWorlds base good
  have fixed :=
    Cryptopals.Fault66HostTraceQueryInvariance.fixed_trace_event_determined_by_frame_prior
        templates keys completed completedBound stage history historyBound
  have determined : ∀ first second : Point × Point → Sample,
      (∀ input ∈ frame.prior, first input = second input) →
      (Event first ↔ Event second) := by
    intro first second agree
    exact (eventEq first).trans
      ((fixed first second agree).trans (eventEq second).symm)
  exact adaptive_measured_good_at_least_one_in_4097
    frame Event determined eventNonempty

end Cryptopals.Fault66CurveMeasuredJointSource
