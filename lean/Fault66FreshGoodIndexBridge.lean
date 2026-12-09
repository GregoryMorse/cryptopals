import Fault66GoodIndexMembership
import Fault66CurveFreshFunctionLaw
import Fault66DirectConstructedTrace

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! A counted fresh table/function outcome chooses a stopping index in the
adaptive finite trial tree. This is a deterministic implication only. -/
namespace Cryptopals.Fault66FreshGoodIndexBridge

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66ActualPairOutcomeCount
open Cryptopals.Fault66JointSourceTrialMass
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66IndexedSourceHazard
open Cryptopals.Fault66GoodIndexMembership
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectConstructedTrace

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

noncomputable local instance : Fintype Point := Fintype.ofFinite _

theorem fresh_good_world_continues_false
    (frame : SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    (key : Fin (order - 1))
    (world : EventFunctions Event)
    (fresh : key ∉ priorCollisions frame)
    (good : world ∈ candidateGoodWorlds frame Event key) :
    continues frame.known (fullBits frame) frame.targeted
      (priorCollisions frame) (hostIndex frame key world.val) = false := by
  classical
  have goodProperty :
      world.val (targetInput frame.known frame.targeted key) = 0 ∧
      ∀ pair : ClearInput
        (clearInputs frame.known (fullBits frame) frame.targeted key),
        world.val pair.val ≠ 0 := by
    have raw := good
    simp only [candidateGoodWorlds, Finset.mem_filter,
      Finset.mem_univ, true_and] at raw
    exact raw
  let assignment : GoodPairAssignment
      (clearInputs frame.known (fullBits frame) frame.targeted key)
      (targetInput frame.known frame.targeted key) :=
    ⟨fun input => world.val input.val, goodProperty⟩
  let witness : FreshGoodChoice frame.known (fullBits frame)
      frame.targeted (priorCollisions frame) :=
    ⟨⟨key, fresh⟩, assignment⟩
  have indexed : hostIndex frame key world.val =
      (Fintype.equivFin (FullChoice frame.known (fullBits frame)
        frame.targeted))
        (includeGood frame.known (fullBits frame)
          frame.targeted (priorCollisions frame) witness) := rfl
  rw [indexed]
  exact included_good_stops frame.known (fullBits frame)
    frame.targeted (priorCollisions frame) witness

theorem fresh_good_world_stops
    (frame : SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    (key : Fin (order - 1))
    (world : EventFunctions Event)
    (fresh : key ∉ priorCollisions frame)
    (good : world ∈ candidateGoodWorlds frame Event key) :
    sourceKeep frame (hostIndex frame key world.val) = false := by
  exact fresh_good_world_continues_false frame Event key world fresh good

end Cryptopals.Fault66FreshGoodIndexBridge
