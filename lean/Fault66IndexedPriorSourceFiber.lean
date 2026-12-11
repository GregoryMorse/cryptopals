import Fault66NativeReachedPrefix

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Factor an indexed reached stage/history event through the finite prefix
of raw reserved tables and one shared output function. This identifies the
prior-state event used by the conditional finite-product law; it does not
assert that the complete source has a uniform or independent distribution. -/
namespace Cryptopals.Fault66IndexedPriorSourceFiber

open Cryptopals.Fault66NativeReachedPrefix
open Cryptopals.Fault66DirectSampledTrace

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

abbrev Source := (Fin requests → RawTable) × World

def PriorSlot (stage : Fin 123) (count : Nat) :=
  {sourceSlot : Fin requests //
    sourceSlot.val < stage.val * attempts + count}

def priorView (stage : Fin 123) (count : Nat)
    (source : Source) :
    (PriorSlot stage count → RawTable) × World :=
  (fun sourceSlot => source.1 sourceSlot.val, source.2)

def sourceReachedHistory
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (source : Source) (stage : Fin 123)
    (count : Nat) (history : List Nat) : Prop :=
  indexedReachedHistory frames
    (fun sourceSlot (_ : Unit) => source.1 sourceSlot)
    (fun _ => source.2) fullBits () stage count history

theorem prior_view_eq_world
    (stage : Fin 123) (count : Nat)
    (first second : Source)
    (same : priorView stage count first =
      priorView stage count second) :
    first.2 = second.2 := by
  exact congrArg
    (fun view : (PriorSlot stage count → RawTable) × World => view.2)
    same

theorem prior_view_eq_raw_at
    (stage : Fin 123) (count : Nat)
    (first second : Source)
    (same : priorView stage count first =
      priorView stage count second)
    (sourceSlot : Fin requests)
    (before : sourceSlot.val < stage.val * attempts + count) :
    first.1 sourceSlot = second.1 sourceSlot := by
  have functionsEq := congrArg Prod.fst same
  exact congrFun functionsEq ⟨sourceSlot, before⟩

theorem source_reached_history_iff_of_prior_view
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (first second : Source) (stage : Fin 123)
    (count : Nat) (bounded : count ≤ attempts)
    (history : List Nat)
    (same : priorView stage count first =
      priorView stage count second) :
    sourceReachedHistory frames fullBits first stage count history ↔
      sourceReachedHistory frames fullBits second stage count history := by
  have worldEq := prior_view_eq_world stage count first second same
  have rawEq : ∀ sourceSlot : Fin requests,
      sourceSlot.val < stage.val * attempts + count →
      first.1 sourceSlot = second.1 sourceSlot := by
    intro sourceSlot before
    exact prior_view_eq_raw_at stage count first second same
      sourceSlot before
  have invariant := indexed_reached_history_iff_of_prior_raw_tables
    frames
    (fun sourceSlot (_ : Unit) => first.1 sourceSlot)
    (fun sourceSlot (_ : Unit) => second.1 sourceSlot)
    (fun _ => first.2) fullBits () stage count bounded history
    (by intro sourceSlot before; exact rawEq sourceSlot before)
  simpa only [sourceReachedHistory, worldEq] using invariant

theorem source_reached_history_factors_through_prior_view
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (stage : Fin 123) (count : Nat)
    (bounded : count ≤ attempts) (history : List Nat) :
    ∃ priorEvent : ((PriorSlot stage count → RawTable) × World) → Prop,
      ∀ source : Source,
        sourceReachedHistory frames fullBits source stage count history ↔
          priorEvent (priorView stage count source) := by
  refine ⟨fun view => ∃ source : Source,
    priorView stage count source = view ∧
      sourceReachedHistory frames fullBits source stage count history,
    ?_⟩
  intro source
  constructor
  · intro reached
    exact ⟨source, rfl, reached⟩
  · rintro ⟨witness, same, reached⟩
    exact (source_reached_history_iff_of_prior_view
      frames fullBits witness source stage count bounded history same).mp
      reached

end Cryptopals.Fault66IndexedPriorSourceFiber
