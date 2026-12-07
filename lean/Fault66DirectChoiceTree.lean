import Fault66SourceTrialBridge
import Fault66HalfBudgetTree
import Fault66VariableChoiceComposition

set_option autoImplicit false
set_option Elab.async false
set_option linter.constructorNameAsVariable false

/-! Direct source-shaped choice and continuation functions. This avoids
projecting the proof-heavy `Trial` record when relating recorded host choices
to the finite adaptive tree. It makes no claim about deterministic SHA-256. -/
namespace Cryptopals.Fault66DirectChoiceTree

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IndexedSourceHazard
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66VariableChoiceComposition
open Cryptopals.Fault66HalfBudgetTree

private abbrev order : Nat := Cryptopals.ConcreteCurve.challenge60Order

noncomputable def sourceChoices (frame : SourceFrame) : Nat :=
  Fintype.card (FullChoice frame.known (fullBits frame) frame.targeted)

noncomputable def sourceKeep (frame : SourceFrame)
    (index : Fin (sourceChoices frame)) : Bool :=
  Cryptopals.Fault66IndexedSourceHazard.continues
    frame.known (fullBits frame) frame.targeted
    (priorCollisions frame) index

noncomputable def choices (frames : List Nat → SourceFrame)
    (history : List Nat) : Nat := sourceChoices (frames history)

noncomputable def keep (frames : List Nat → SourceFrame)
    (history : List Nat) (index : Nat) : Bool :=
  if inRange : index < choices frames history then
    sourceKeep (frames history) ⟨index, inRange⟩ else false

theorem source_choices_positive (frame : SourceFrame) :
    0 < sourceChoices frame := by
  classical
  let key : Fin (order - 1) := ⟨0, by decide⟩
  have witness : Nonempty (FullChoice frame.known
      (fullBits frame) frame.targeted) :=
    ⟨⟨key, fun _ => 0⟩⟩
  exact Fintype.card_pos_iff.mpr witness

theorem keep_at_index (frames : List Nat → SourceFrame)
    (history : List Nat) (index : Fin (choices frames history)) :
    keep frames history index.val =
      sourceKeep (frames history)
        ⟨index.val, by simpa only [choices] using index.isLt⟩ := by
  unfold keep
  split_ifs with inRange
  · rfl
  · exact False.elim (inRange index.isLt)

theorem source_hazard (frame : SourceFrame) :
    4097 * ((Finset.univ : Finset (Fin (sourceChoices frame))).filter
      (fun index => sourceKeep frame index = true)).card ≤
      4096 * sourceChoices frame := by
  rcases frame with ⟨known, later, actual, targeted, next, prior,
    different, knownLength, fullLength, canonical, priorCap⟩
  convert indexed_source_hazard known later actual targeted next prior
    different knownLength fullLength canonical priorCap using 1
  all_goals rfl

theorem adaptive_hazard (frames : List Nat → SourceFrame)
    (history : List Nat) :
    4097 * badChoices (choices frames) (keep frames) history ≤
      4096 * choices frames history := by
  classical
  let frame := frames history
  change 4097 * ((Finset.univ : Finset (Fin (sourceChoices frame))).filter
      (fun index => keep frames history index.val = true)).card ≤
    4096 * sourceChoices frame
  have filterEq :
      (Finset.univ : Finset (Fin (sourceChoices frame))).filter
        (fun index => keep frames history index.val = true) =
      (Finset.univ : Finset (Fin (sourceChoices frame))).filter
        (fun index => sourceKeep frame index = true) := by
    ext index
    simp only [Finset.mem_filter, Finset.mem_univ, true_and]
    have same : keep frames history index.val = sourceKeep frame index := by
      unfold keep
      split_ifs with inRange
      · congr 1
      · exact False.elim (inRange (by
          simpa only [choices, frame] using index.isLt))
    rw [same]
  rw [filterEq]
  exact source_hazard frame

theorem full_length_half_budget (frames : List Nat → SourceFrame) :
    123 * failureMass (choices frames) (keep frames)
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] ≤
        (1 : ℚ) / 2 ^ 129 := by
  exact full_length_variable_choice_budget_129
      (choices frames) (keep frames)
      (fun history => source_choices_positive (frames history))
      (adaptive_hazard frames)

end Cryptopals.Fault66DirectChoiceTree
