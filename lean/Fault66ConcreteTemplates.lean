import Fault66SourceTrialBridge
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Construct every stage frame directly from the admitted secret bits. -/
namespace Cryptopals.Fault66ConcreteTemplates

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.FaultOracle

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order

theorem exists_stage_frame (full : List Bool)
    (length : full.length = 124)
    (canonical : coefficient 1 full < order)
    (stage : Fin 123) :
    ∃ frame : SourceFrame,
      frame.known = full.take stage.val ∧
      fullBits frame = full := by
  have enough : 2 ≤ (full.drop stage.val).length := by
    simp only [List.length_drop]
    omega
  cases tailEq : full.drop stage.val with
  | nil => simp [tailEq] at enough
  | cons actual rest =>
    cases restEq : rest with
    | nil => simp [tailEq, restEq] at enough
    | cons next later =>
      have split : full = full.take stage.val ++ actual :: next :: later := by
        have takeDrop := List.take_append_drop stage.val full
        simpa [tailEq, restEq] using takeDrop.symm
      let frame : SourceFrame := {
        known := full.take stage.val
        later := later
        actual := actual
        targeted := !actual
        next := next
        prior := ∅
        different := by cases actual <;> decide
        knownLength := by simp; omega
        fullLength := by rw [← split]; exact length
        canonical := by rw [← split]; exact canonical
        priorCap := by simp
      }
      exact ⟨frame, rfl, by simpa [frame, fullBits] using split.symm⟩

noncomputable def templates (full : List Bool)
    (length : full.length = 124)
    (canonical : coefficient 1 full < order) :
    Fin 123 → List Nat → SourceFrame :=
  fun stage _ => Classical.choose (exists_stage_frame full length canonical stage)

theorem templates_known (full : List Bool)
    (length : full.length = 124)
    (canonical : coefficient 1 full < order)
    (stage : Fin 123) (history : List Nat) :
    (templates full length canonical stage history).known =
      full.take stage.val :=
  (Classical.choose_spec (exists_stage_frame full length canonical stage)).1

theorem templates_full (full : List Bool)
    (length : full.length = 124)
    (canonical : coefficient 1 full < order)
    (stage : Fin 123) (history : List Nat) :
    fullBits (templates full length canonical stage history) = full :=
  (Classical.choose_spec (exists_stage_frame full length canonical stage)).2

end Cryptopals.Fault66ConcreteTemplates
