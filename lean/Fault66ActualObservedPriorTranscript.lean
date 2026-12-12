import Fault66ActualPriorIndexEarlierHistories
import Fault66FinitePriorTranscript
import Fault66ChoiceUpperBound

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Encode actual completed earlier histories in the bounded prior
transcript type, then show this observation is fixed by the actual finite
raw/output prior index at every reached current prefix. -/
namespace Cryptopals.Fault66ActualObservedPriorTranscript

open Cryptopals.Fault66ActualPriorIndexEarlierHistories
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66ChoiceUpperBound
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem host_trace_values_below_upper
    (frames : List Nat → SourceFrame)
    (keys : List Nat →
      Fin (Cryptopals.ConcreteCurve.challenge60Order - 1))
    (outputs : World)
    (remaining : Nat) (history : List Nat) :
    ∀ value ∈ hostTrace frames keys outputs remaining history,
      value < choiceUpper := by
  induction remaining generalizing history with
  | zero =>
      intro value member
      simp [hostTrace] at member
  | succ previous ih =>
      intro value member
      simp only [hostTrace, List.mem_cons] at member
      rcases member with head | tail
      · subst value
        exact source_choice_index_below_upper
          (frames history) (hostIndex (frames history) (keys history) outputs)
      · exact ih (history ++ [
          (hostIndex (frames history) (keys history) outputs).val])
          value tail

theorem completed_history_values_below_upper
    {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (full : List Bool)
    (run : Ω) (stage : Fin 123) :
    ∀ value ∈ completedHistory frames draws worlds full run stage,
      value < choiceUpper := by
  intro value member
  have inTrace : value ∈ indexedTrace frames draws worlds run stage :=
    List.mem_of_mem_take member
  exact host_trace_values_below_upper
    (frames stage) (sampledKeys draws run stage) (worlds run)
    attempts [] value inTrace

noncomputable def actualObservedPrior
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (raw : RawSource) (world : World) : PriorTraceState stage :=
  let draws : Fin requests → Unit → RawTable :=
    fun sourceSlot _ => raw sourceSlot
  let worlds : Unit → World := fun _ => world
  let completed := completedHistory templates draws worlds full ()
  fun previous =>
    encodeHistory (completed (priorStage stage previous))
      (completed_history_values_below_upper templates draws worlds full ()
        (priorStage stage previous))

theorem encode_history_congr
    (first second : List Nat)
    (firstBound : ∀ value ∈ first, value < choiceUpper)
    (secondBound : ∀ value ∈ second, value < choiceUpper)
    (same : first = second) :
    encodeHistory first firstBound =
      encodeHistory second secondBound := by
  subst second
  rfl

theorem actual_prior_index_fixes_observed_prior
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (same : actualPriorIndex templates full stage history
      firstRaw firstWorld =
      actualPriorIndex templates full stage history
        secondRaw secondWorld) :
    actualObservedPrior templates full stage firstRaw firstWorld =
      actualObservedPrior templates full stage secondRaw secondWorld := by
  funext previous
  have sameHistory := actual_prior_index_fixes_earlier_completed
    templates full templateKnown templateFull stage history within
    firstRaw secondRaw firstWorld secondWorld same
    (priorStage stage previous) previous.isLt
  change encodeHistory
      (completedHistory templates
        (fun slot (_ : Unit) => firstRaw slot)
        (fun _ => firstWorld) full () (priorStage stage previous))
      (completed_history_values_below_upper templates
        (fun slot (_ : Unit) => firstRaw slot)
        (fun _ => firstWorld) full () (priorStage stage previous)) =
    encodeHistory
      (completedHistory templates
        (fun slot (_ : Unit) => secondRaw slot)
        (fun _ => secondWorld) full () (priorStage stage previous))
      (completed_history_values_below_upper templates
        (fun slot (_ : Unit) => secondRaw slot)
        (fun _ => secondWorld) full () (priorStage stage previous))
  exact encode_history_congr _ _ _ _ sameHistory

end Cryptopals.Fault66ActualObservedPriorTranscript
