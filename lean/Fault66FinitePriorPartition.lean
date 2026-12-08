import Fault66FinitePriorTranscript
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false

/-! The finite tape remembers a bounded history exactly. Thus equality of
prior states is equality of all earlier completed source-choice histories,
and the fibers of the observed state form a genuine finite partition. -/
namespace Cryptopals.Fault66FinitePriorPartition

open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66ChoiceUpperBound
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectStageEvent
open Cryptopals.Fault66DirectWeightedStageEvent
open Cryptopals.Fault66PriorStateStageBudget
open MeasureTheory
open ProbabilityTheory

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem encode_history_injective_bounded
    (first second : List Nat)
    (firstBound : ∀ value ∈ first, value < choiceUpper)
    (secondBound : ∀ value ∈ second, value < choiceUpper)
    (firstLength : first.length ≤ attempts)
    (secondLength : second.length ≤ attempts)
    (same : encodeHistory first firstBound =
      encodeHistory second secondBound) : first = second := by
  have lengthEq : first.length = second.length := by
    by_contra unequal
    have split : first.length < second.length ∨
        second.length < first.length := by omega
    rcases split with shorter | shorter
    · let slot : Fin attempts := ⟨first.length, by omega⟩
      have atSlot := congrArg
        (fun tape : BoundedStageTrace => (tape slot).map Fin.val) same
      have after := encode_history_after first firstBound slot
        (by simp only [slot]; omega)
      have before := encode_history_at second secondBound slot
        (by simpa only [slot] using shorter)
      rw [after, before] at atSlot
      simp at atSlot
    · let slot : Fin attempts := ⟨second.length, by omega⟩
      have atSlot := congrArg
        (fun tape : BoundedStageTrace => (tape slot).map Fin.val) same
      have before := encode_history_at first firstBound slot
        (by simpa only [slot] using shorter)
      have after := encode_history_after second secondBound slot
        (by simp only [slot]; omega)
      rw [before, after] at atSlot
      simp at atSlot
  apply List.ext_getElem lengthEq
  intro index insideFirst insideSecond
  let slot : Fin attempts := ⟨index, by omega⟩
  have atSlot := congrArg
    (fun tape : BoundedStageTrace => (tape slot).map Fin.val) same
  rw [encode_history_at first firstBound slot (by simpa only [slot] using insideFirst),
    encode_history_at second secondBound slot
      (by simpa only [slot] using insideSecond)] at atSlot
  exact Option.some.inj atSlot

def stateEvent {Ω : Type*} (stage : Fin 123)
    (observed : Ω → PriorTraceState stage)
    (state : PriorTraceState stage) : Set Ω :=
  observed ⁻¹' {state}

theorem state_events_disjoint {Ω : Type*} (stage : Fin 123)
    (observed : Ω → PriorTraceState stage) :
    Pairwise (fun first second : PriorTraceState stage =>
      Disjoint (stateEvent stage observed first)
        (stateEvent stage observed second)) := by
  intro first second different
  apply Set.disjoint_left.mpr
  intro sample inFirst inSecond
  have firstEq : observed sample = first := by
    simpa only [stateEvent, Set.mem_preimage, Set.mem_singleton_iff] using inFirst
  have secondEq : observed sample = second := by
    simpa only [stateEvent, Set.mem_preimage, Set.mem_singleton_iff] using inSecond
  exact different (firstEq.symm.trans secondEq)

theorem state_events_cover {Ω : Type*} (stage : Fin 123)
    (observed : Ω → PriorTraceState stage) :
    (⋃ state, stateEvent stage observed state) = Set.univ := by
  ext sample
  simp [stateEvent]

theorem finite_prior_stage_failure_le
    {Ω : Type*} [MeasurableSpace Ω]
    (stage : Fin 123)
    [MeasurableSpace (PriorTraceState stage)]
    [MeasurableSingletonClass (PriorTraceState stage)]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (observed : Ω → PriorTraceState stage)
    (observable : Measurable observed)
    (frames : PriorTraceState stage → List Nat → SourceFrame)
    (reached : PriorTraceState stage → List Nat → Set Ω)
    (rootInState : ∀ state, reached state [] ⊆
      stateEvent stage observed state)
    (law : ∀ state, WeightedLaw P (frames state) (reached state)) :
    P.real (⋃ state : PriorTraceState stage,
      stageFailure (frames state) (reached state)) ≤
        ((4096 : ℝ) / 4097) ^ attempts := by
  exact partitioned_stage_failure_le P (stateEvent stage observed)
    (state_events_disjoint stage observed)
    (fun state => observable (measurableSet_singleton state))
    frames reached rootInState law

end Cryptopals.Fault66FinitePriorPartition
