import Fault66ChoiceUpperBound
import Fault66PriorStateStageBudget
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Every completed stage transcript is a bounded list of source-choice
indices. The uniform alphabet bound embeds all such transcripts in a single
finite type, allowing the prior-state budget to partition adaptive runs. -/
namespace Cryptopals.Fault66FinitePriorTranscript

open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66ChoiceUpperBound
open Cryptopals.Fault66SourceTrialBridge

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

def ValidSourceHistory (frames : List Nat → SourceFrame)
    (history : List Nat) : Prop :=
  ∀ (index : Nat) (inside : index < history.length),
    history[index] < sourceChoices (frames (history.take index))

theorem valid_history_values_below_upper
    (frames : List Nat → SourceFrame) (history : List Nat)
    (valid : ValidSourceHistory frames history)
    (value : Nat) (member : value ∈ history) :
    value < choiceUpper := by
  obtain ⟨index, inside, equal⟩ := List.mem_iff_getElem.mp member
  rw [← equal]
  exact lt_of_lt_of_le (valid index inside)
    (source_choices_le_choice_upper (frames (history.take index)))

abbrev BoundedStageTrace := Fin attempts → Option (Fin choiceUpper)

noncomputable def encodeHistory (history : List Nat)
    (bounded : ∀ value ∈ history, value < choiceUpper) :
    BoundedStageTrace := by
  classical
  exact fun slot =>
    if inside : slot.val < history.length then
      some ⟨history[slot.val], bounded _ (List.getElem_mem inside)⟩
    else none

theorem encode_history_at (history : List Nat)
    (bounded : ∀ value ∈ history, value < choiceUpper)
    (slot : Fin attempts) (inside : slot.val < history.length) :
    (encodeHistory history bounded slot).map Fin.val =
      some history[slot.val] := by
  classical
  simp [encodeHistory, inside]

theorem encode_history_after (history : List Nat)
    (bounded : ∀ value ∈ history, value < choiceUpper)
    (slot : Fin attempts) (outside : history.length ≤ slot.val) :
    encodeHistory history bounded slot = none := by
  classical
  simp [encodeHistory, Nat.not_lt.mpr outside]

noncomputable def encodeSourceHistory
    (frames : List Nat → SourceFrame) (history : List Nat)
    (valid : ValidSourceHistory frames history) :
    BoundedStageTrace :=
  encodeHistory history (valid_history_values_below_upper frames history valid)

abbrev PriorTraceState (stage : Fin 123) :=
  Fin stage.val → BoundedStageTrace

def priorStage (stage : Fin 123) (previous : Fin stage.val) : Fin 123 :=
  ⟨previous.val, lt_trans previous.isLt stage.isLt⟩

noncomputable def encodePrior
    (frames : Fin 123 → List Nat → SourceFrame)
    (completed : Fin 123 → List Nat)
    (valid : ∀ previous, ValidSourceHistory (frames previous)
      (completed previous)) (stage : Fin 123) : PriorTraceState stage :=
  fun previous =>
    encodeSourceHistory (frames (priorStage stage previous))
      (completed (priorStage stage previous))
      (valid (priorStage stage previous))

theorem prior_trace_state_finite (stage : Fin 123) :
    Finite (PriorTraceState stage) := by infer_instance

theorem encode_prior_at
    (frames : Fin 123 → List Nat → SourceFrame)
    (completed : Fin 123 → List Nat)
    (valid : ∀ previous, ValidSourceHistory (frames previous)
      (completed previous)) (stage : Fin 123)
    (previous : Fin stage.val) (slot : Fin attempts)
    (inside : slot.val < (completed (priorStage stage previous)).length) :
    ((encodePrior frames completed valid stage previous slot).map Fin.val) =
      some (completed (priorStage stage previous))[slot.val] := by
  simp only [encodePrior, encodeSourceHistory]
  exact encode_history_at _ _ slot inside

end Cryptopals.Fault66FinitePriorTranscript
