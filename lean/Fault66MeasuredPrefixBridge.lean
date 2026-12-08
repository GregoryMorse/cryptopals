import Fault66CurveMeasuredJointSource
import Fault66PrefixChildPartition
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option linter.constructorNameAsVariable false

/-! Transfer the measured accepted-table/fresh-function source bound to the
aggregate mass of successful children of a reached, recorded prefix. The
conditional source law and the identification of a successful sampled choice
with the corresponding prefix child are stated separately. -/
namespace Cryptopals.Fault66MeasuredPrefixBridge

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66CurveMeasuredJointSource
open Cryptopals.Fault66JointTableMeasure
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66IdealOutcomeCount
open scoped ENNReal

private abbrev order : Nat := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

def goodPrefix {Ω : Type*} (trace : Ω → List Nat)
    (history : List Nat) {n : Nat} (successful : Fin n → Bool) : Set Ω :=
  ⋃ choice : Fin n,
    if successful choice then ∅ else
      prefixEvent trace (history ++ [choice.val])

theorem good_prefix_mass {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsFiniteMeasure P]
    (trace : Ω → List Nat) (history : List Nat)
    {n : Nat} (successful : Fin n → Bool)
    (measurable : ∀ choice : Fin n,
      MeasurableSet (prefixEvent trace (history ++ [choice.val]))) :
    P.real (goodPrefix trace history successful) =
      ∑ choice : Fin n,
        if successful choice then 0 else
          P.real (prefixEvent trace (history ++ [choice.val])) := by
  classical
  let child : Fin n → Set Ω :=
    fun choice => if successful choice then ∅ else
      prefixEvent trace (history ++ [choice.val])
  have pairwise : Pairwise (fun first second : Fin n =>
        Disjoint (child first) (child second)) := by
    intro first second different
    by_cases firstGood : successful first
    · simp [child, firstGood]
    by_cases secondGood : successful second
    · simp [child, secondGood]
    apply Set.disjoint_left.mpr
    intro outcome inFirst inSecond
    simp only [child, firstGood] at inFirst
    simp only [child, secondGood] at inSecond
    obtain ⟨tailFirst, eqFirst⟩ := inFirst
    obtain ⟨tailSecond, eqSecond⟩ := inSecond
    have equalTails : first.val :: tailFirst =
        second.val :: tailSecond := by
      apply List.append_cancel_left
      simpa only [List.append_assoc, List.singleton_append] using
        eqFirst.symm.trans eqSecond
    have equalHeads : first.val = second.val := by
      have heads := congrArg List.head? equalTails
      simpa using heads
    exact different (Fin.ext equalHeads)
  have measurableChild : ∀ choice : Fin n,
      MeasurableSet (child choice) := by
    intro choice
    by_cases h : successful choice
    · simp [child, h]
    · simpa [child, h] using measurable choice
  have finiteChild : ∀ choice : Fin n,
      P (child choice) ≠ ∞ := by
    intro choice
    finiteness
  calc
    P.real (goodPrefix trace history successful) =
        P.real (⋃ choice, child choice) := rfl
    _ = ∑ choice, P.real (child choice) :=
      measureReal_iUnion_fintype pairwise measurableChild finiteChild
    _ = ∑ choice : Fin n,
          if successful choice then 0 else
            P.real (prefixEvent trace (history ++ [choice.val])) := by
      apply Finset.sum_congr rfl
      intro choice _
      by_cases h : successful choice
      · simp [child, h]
      · simp [child, h]

theorem reached_good_total_of_joint_law
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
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
    (eventNonempty : Nonempty (EventFunctions Event))
    (trace : Ω → List Nat)
    (sample : Ω → RawTable × EventFunctions Event)
    (measurableChildren : ∀ choice : Fin (choices
      (Cryptopals.Fault66GlobalPriorFrames.globalFrames
        templates keys completed completedBound stage) history),
      MeasurableSet (prefixEvent trace (history ++ [choice.val])))
    (sourceLaw :
      let frame := Cryptopals.Fault66GlobalPriorFrames.globalFrames
        templates keys completed completedBound stage history
      let selected := (Finset.univ : Finset (Fin (order - 1))).filter
        (fun key => key ∉ priorCollisions frame)
      let good := jointEvent selected (candidateGoodWorlds frame Event)
      let base : Finset (RawTable × EventFunctions Event) := jointBase
      P.real (prefixEvent trace history ∩ sample ⁻¹' (good : Set _)) =
        P.real (prefixEvent trace history) *
          (uniformOn (↑base : Set (RawTable × EventFunctions Event))).real
            (↑good : Set (RawTable × EventFunctions Event)))
    (sourceToPrefix :
      let frame := Cryptopals.Fault66GlobalPriorFrames.globalFrames
        templates keys completed completedBound stage history
      let selected := (Finset.univ : Finset (Fin (order - 1))).filter
        (fun key => key ∉ priorCollisions frame)
      let good := jointEvent selected (candidateGoodWorlds frame Event)
      prefixEvent trace history ∩ sample ⁻¹' (good : Set _) ⊆
        goodPrefix trace history (fun choice : Fin (choices
          (Cryptopals.Fault66GlobalPriorFrames.globalFrames
            templates keys completed completedBound stage) history) =>
              keep (Cryptopals.Fault66GlobalPriorFrames.globalFrames
                templates keys completed completedBound stage)
                history choice.val)) :
    P.real (prefixEvent trace history) / 4097 ≤
      ∑ choice : Fin (choices
        (Cryptopals.Fault66GlobalPriorFrames.globalFrames
          templates keys completed completedBound stage) history),
        if keep (Cryptopals.Fault66GlobalPriorFrames.globalFrames
            templates keys completed completedBound stage) history choice.val
          then 0 else
          P.real (prefixEvent trace (history ++ [choice.val])) := by
  have measured := reached_measured_good_at_least_one_in_4097
    templates keys completed completedBound stage history historyBound
    Event eventEq eventNonempty
  dsimp only at sourceLaw sourceToPrefix measured
  have nonnegative : 0 ≤ P.real (prefixEvent trace history) :=
    measureReal_nonneg
  have scaled := mul_le_mul_of_nonneg_left measured nonnegative
  rw [← sourceLaw] at scaled
  have finiteGood :
      P (goodPrefix trace history (fun choice : Fin (choices
        (Cryptopals.Fault66GlobalPriorFrames.globalFrames
          templates keys completed completedBound stage) history) =>
            keep (Cryptopals.Fault66GlobalPriorFrames.globalFrames
              templates keys completed completedBound stage)
              history choice.val)) ≠ ∞ := by
    finiteness
  have includedMass := measureReal_mono sourceToPrefix finiteGood
  have total := scaled.trans includedMass
  have mass := good_prefix_mass P trace history
    (fun choice : Fin (choices
      (Cryptopals.Fault66GlobalPriorFrames.globalFrames
        templates keys completed completedBound stage) history) =>
          keep (Cryptopals.Fault66GlobalPriorFrames.globalFrames
            templates keys completed completedBound stage) history choice.val)
    measurableChildren
  rw [mass] at total
  simpa only [div_eq_mul_inv, one_mul] using total

end Cryptopals.Fault66MeasuredPrefixBridge
