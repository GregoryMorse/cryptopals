import Fault66VariableChoiceComposition
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Package a finite uniform trial with a checked conditional hazard. An
adaptive family may select a different trial record at every reached history.
The dependent choice space stays inside the record, keeping the tree proof
small even when concrete trial spaces contain curve-point functions. -/
namespace Cryptopals.Fault66AbstractTrialTree

structure Trial where
  choices : Nat
  positive : 0 < choices
  continues : Fin choices → Bool
  hazard : 4097 * ((Finset.univ : Finset (Fin choices)).filter
    (fun choice => continues choice = true)).card ≤ 4096 * choices

abbrev choiceCount (trials : List Nat → Trial) (history : List Nat) : Nat :=
  (trials history).choices

noncomputable def continues (trials : List Nat → Trial)
    (history : List Nat) (index : Nat) : Bool :=
  if inRange : index < choiceCount trials history then
    (trials history).continues ⟨index, inRange⟩
  else false

theorem reached_history_hazard (trials : List Nat → Trial)
    (history : List Nat) :
    4097 * Cryptopals.Fault66VariableChoiceComposition.badChoices
      (choiceCount trials) (continues trials) history ≤
        4096 * choiceCount trials history := by
  classical
  have same (choice : Fin (choiceCount trials history)) :
      continues trials history choice.val =
        (trials history).continues choice := by
    unfold continues
    split_ifs with inRange
    · have indexEq : (⟨choice.val, inRange⟩ :
          Fin (choiceCount trials history)) = choice := Fin.ext rfl
      exact congrArg (trials history).continues indexEq
    · exact False.elim (inRange choice.isLt)
  have filterEq :
      ((Finset.univ : Finset (Fin (choiceCount trials history))).filter
        (fun choice => continues trials history choice.val = true)) =
      (Finset.univ : Finset (Fin (choiceCount trials history))).filter
        (fun choice => (trials history).continues choice = true) := by
    ext choice
    simp only [Finset.mem_filter, Finset.mem_univ, true_and]
    rw [same choice]
  change 4097 * ((Finset.univ : Finset (Fin (choiceCount trials history))).filter
    (fun choice => continues trials history choice.val = true)).card ≤
      4096 * choiceCount trials history
  rw [filterEq]
  exact (trials history).hazard

theorem full_length_budget (trials : List Nat → Trial) :
    123 * Cryptopals.Fault66VariableChoiceComposition.failureMass
      (choiceCount trials) (continues trials)
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] ≤
        (1 : ℚ) / 2 ^ 128 := by
  exact Cryptopals.Fault66VariableChoiceComposition.full_length_variable_choice_budget
    (choiceCount trials) (continues trials)
    (fun history => (trials history).positive)
    (reached_history_hazard trials)

end Cryptopals.Fault66AbstractTrialTree
