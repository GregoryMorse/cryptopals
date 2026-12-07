import Fault66AbstractTrialTree
import Fault66IndexedSourceHazard
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Package each admitted source-shaped ideal trial as a finite adaptive
trial record. The resulting history-dependent family inherits the checked
123-stage exhaustion bound. These frames describe uniform scalar draws and
independent fresh six-bit outputs, not the current deterministic SHA host. -/
namespace Cryptopals.Fault66SourceTrialBridge

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66IndexedSourceHazard
open Cryptopals.Fault66AbstractTrialTree

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

structure SourceFrame where
  known : List Bool
  later : List Bool
  actual : Bool
  targeted : Bool
  next : Bool
  prior : Finset (Point × Point)
  different : actual ≠ targeted
  knownLength : known.length ≤ 122
  fullLength : (known ++ actual :: next :: later).length = 124
  canonical : Cryptopals.FaultOracle.coefficient 1
    (known ++ actual :: next :: later) < order
  priorCap : prior.card ≤ allocatedTrials * callsPerTrial

def fullBits (frame : SourceFrame) : List Bool :=
  frame.known ++ frame.actual :: frame.next :: frame.later

def priorCollisions (frame : SourceFrame) : Finset (Fin (order - 1)) :=
  Cryptopals.Fault66AdaptiveFreshnessMath.collisions
    (Cryptopals.Fault66SourcePairEnvelope.proposedPairs
      frame.known (fullBits frame)).toFinset frame.prior inputPair

noncomputable def sourceTrial (frame : SourceFrame) : Trial := by
  classical
  refine {
    choices := Fintype.card (FullChoice frame.known
      (fullBits frame) frame.targeted)
    positive := ?_
    continues := Cryptopals.Fault66IndexedSourceHazard.continues
      frame.known (fullBits frame) frame.targeted (priorCollisions frame)
    hazard := ?_ }
  · let key : Fin (order - 1) := ⟨0, by decide⟩
    have witness : Nonempty (FullChoice frame.known
        (fullBits frame) frame.targeted) :=
      ⟨⟨key, fun _ => 0⟩⟩
    exact Fintype.card_pos_iff.mpr witness
  · exact indexed_source_hazard frame.known frame.later
      frame.actual frame.targeted frame.next frame.prior frame.different
      frame.knownLength frame.fullLength frame.canonical frame.priorCap

noncomputable def sourceTrials (frames : List Nat → SourceFrame) :
    List Nat → Trial :=
  fun history => sourceTrial (frames history)

theorem full_length_source_ideal_budget
    (frames : List Nat → SourceFrame) :
    123 * Cryptopals.Fault66VariableChoiceComposition.failureMass
      (choiceCount (sourceTrials frames))
      (Cryptopals.Fault66AbstractTrialTree.continues (sourceTrials frames))
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] ≤
        (1 : ℚ) / 2 ^ 128 := by
  exact full_length_budget (sourceTrials frames)

end Cryptopals.Fault66SourceTrialBridge
