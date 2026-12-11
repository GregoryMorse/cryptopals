import Fault66ActualReachedHistoryFiber

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Record the raw tables and shared-output values that a reached
history may already have exposed. The complete reached event factors
through this finite prior-state index. -/
namespace Cryptopals.Fault66ActualPriorStateIndex

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66NativeReachedPrefix
open Cryptopals.Fault66ActualReachedHistoryFiber
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable

private abbrev PriorState (stage : Fin 123) (count : Nat) :=
  (PriorSlot stage count → RawTable) ×
    ((Point × Point) → Option Sample)

private def pointCode : Point → Option
    (Cryptopals.ConcreteCurve.F × Cryptopals.ConcreteCurve.F)
  | .zero => none
  | .some x y _ => some (x, y)

private theorem point_code_injective : Function.Injective pointCode := by
  intro first second same
  cases first with
  | zero =>
      cases second with
      | zero => rfl
      | some x y h => cases same
  | some x y h =>
      cases second with
      | zero => cases same
      | some x' y' h' =>
          simp only [pointCode, Option.some.injEq, Prod.mk.injEq] at same
          rcases same with ⟨rfl, rfl⟩
          rfl

private instance pointFinite : Finite Point :=
  Finite.of_injective pointCode point_code_injective

private instance priorSlotFinite (stage : Fin 123) (count : Nat) :
    Finite (PriorSlot stage count) :=
  Finite.of_injective Subtype.val Subtype.val_injective

theorem prior_state_finite (stage : Fin 123) (count : Nat) :
    Finite (PriorState stage count) := inferInstance

noncomputable def actualPriorIndex
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) (raw : RawSource) (world : World) :
    PriorState stage history.length :=
  let draws : Fin requests → Unit → RawTable :=
    fun sourceSlot _ => raw sourceSlot
  let worlds : Unit → World := fun _ => world
  let completed := completedHistory templates draws worlds full ()
  let view := priorRawView stage history.length raw
  let queries := priorQuerySet templates stage history.length
    completed history view
  (view, fun input => if input ∈ queries then some (world input) else none)

theorem actual_prior_index_eq_implies_agreement
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (same : actualPriorIndex templates full stage history
      firstRaw firstWorld =
      actualPriorIndex templates full stage history
        secondRaw secondWorld) :
    let firstCompleted := completedHistory templates
      (fun sourceSlot (_ : Unit) => firstRaw sourceSlot)
      (fun _ => firstWorld) full ()
    priorRawView stage history.length firstRaw =
      priorRawView stage history.length secondRaw ∧
    (∀ input ∈ priorQuerySet templates stage history.length
      firstCompleted history
      (priorRawView stage history.length firstRaw),
      firstWorld input = secondWorld input) := by
  intro firstCompleted
  let secondCompleted := completedHistory templates
    (fun sourceSlot (_ : Unit) => secondRaw sourceSlot)
    (fun _ => secondWorld) full ()
  let firstView := priorRawView stage history.length firstRaw
  let secondView := priorRawView stage history.length secondRaw
  let firstQueries := priorQuerySet templates stage history.length
    firstCompleted history firstView
  let secondQueries := priorQuerySet templates stage history.length
    secondCompleted history secondView
  have pairEq :
      (firstView, fun input =>
        if input ∈ firstQueries then some (firstWorld input) else none) =
      (secondView, fun input =>
        if input ∈ secondQueries then some (secondWorld input) else none) :=
    same
  have viewEq : firstView = secondView :=
    congrArg Prod.fst pairEq
  have outputEq := congrArg Prod.snd pairEq
  constructor
  · exact viewEq
  · intro input inFirst
    change input ∈ firstQueries at inFirst
    have atInput := congrFun outputEq input
    change (if input ∈ firstQueries then some (firstWorld input) else none) =
      (if input ∈ secondQueries then some (secondWorld input) else none)
      at atInput
    by_cases inSecond : input ∈ secondQueries
    · simpa [inFirst, inSecond] using atInput
    · simp [inFirst, inSecond] at atInput

noncomputable def actualReachedEvent
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) (raw : RawSource) (world : World) : Prop :=
  let draws : Fin requests → Unit → RawTable :=
    fun sourceSlot _ => raw sourceSlot
  let worlds : Unit → World := fun _ => world
  let completed := completedHistory templates draws worlds full ()
  let completedBound : ∀ previous,
      (completed previous).length ≤ attempts :=
    completed_history_bound templates draws worlds full ()
  let frames := globalFrames templates (sourceKeys raw)
    completed completedBound
  indexedReachedHistory frames draws worlds full () stage
    history.length history

theorem actual_reached_event_eq_of_prior_index
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (same : actualPriorIndex templates full stage history
      firstRaw firstWorld =
      actualPriorIndex templates full stage history
        secondRaw secondWorld) :
    actualReachedEvent templates full stage history firstRaw firstWorld ↔
      actualReachedEvent templates full stage history secondRaw secondWorld := by
  obtain ⟨sameRaw, agree⟩ := actual_prior_index_eq_implies_agreement
    templates full stage history firstRaw secondRaw firstWorld secondWorld same
  exact actual_reached_history_iff_of_reached_prior
    templates firstRaw secondRaw firstWorld secondWorld full
    templateKnown templateFull stage history bounded sameRaw agree

noncomputable def reachedPriorEvent
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) (index : PriorState stage history.length) : Prop :=
  ∃ raw world,
    actualPriorIndex templates full stage history raw world = index ∧
    actualReachedEvent templates full stage history raw world

theorem actual_reached_event_factors_through_prior_index
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (raw : RawSource) (world : World) :
    actualReachedEvent templates full stage history raw world ↔
      reachedPriorEvent templates full stage history
        (actualPriorIndex templates full stage history raw world) := by
  constructor
  · intro reached
    exact ⟨raw, world, rfl, reached⟩
  · rintro ⟨otherRaw, otherWorld, same, reached⟩
    exact (actual_reached_event_eq_of_prior_index
      templates full templateKnown templateFull stage history bounded
      otherRaw raw otherWorld world same).mp reached

end Cryptopals.Fault66ActualPriorStateIndex
