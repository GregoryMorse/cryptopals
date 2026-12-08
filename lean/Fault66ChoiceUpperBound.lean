import Fault66DirectChoiceTree
import Fault66JointSourceTrialMass
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option exponentiation.threshold 500000

/-! One finite index alphabet covers every source-shaped candidate choice
at every challenge-66 stage. This permits bounded prior transcripts to be
encoded in a fixed finite type. -/
namespace Cryptopals.Fault66ChoiceUpperBound

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66JointSourceTrialMass
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66IdealPerPointNumerics

private abbrev order : Nat := challenge60Order

def choiceUpper : Nat := (order - 1) * 64 ^ 265

theorem choice_upper_positive : 0 < choiceUpper := by
  have orderLarge : 1 < order := by decide
  unfold choiceUpper
  exact Nat.mul_pos (by omega) (by positivity)

theorem source_choices_le_choice_upper (frame : SourceFrame) :
    sourceChoices frame ≤ choiceUpper := by
  classical
  let safe :=
    (clearCoefficients frame.known (fullBits frame) frame.targeted).card
  have counts := source_joint_assignment_counts frame.known frame.later
    frame.actual frame.targeted frame.next ∅ frame.different
    frame.knownLength frame.canonical
  have exactCount : sourceChoices frame =
      (order - 1) * idealTotalMass safe := by
    convert counts.1 using 1 <;> rfl
  have safeCap : safe ≤ 264 := by
    simpa only [safe, clearCoefficients] using
      required_clear_card_cap frame.known (fullBits frame)
        frame.targeted frame.fullLength
  have power : 64 ^ (safe + 1) ≤ 64 ^ 265 :=
    Nat.pow_le_pow_right (by decide) (by omega)
  calc
    sourceChoices frame = (order - 1) * 64 ^ (safe + 1) := by
      simpa only [idealTotalMass] using exactCount
    _ ≤ (order - 1) * 64 ^ 265 := Nat.mul_le_mul_left _ power
    _ = choiceUpper := rfl

theorem source_choice_index_below_upper
    (frame : SourceFrame) (index : Fin (sourceChoices frame)) :
    index.val < choiceUpper :=
  lt_of_lt_of_le index.isLt (source_choices_le_choice_upper frame)

end Cryptopals.Fault66ChoiceUpperBound
