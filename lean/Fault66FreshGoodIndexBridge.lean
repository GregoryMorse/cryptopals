import Fault66GoodIndexMembership
import Fault66CurveFreshFunctionLaw
import Fault66DirectConstructedTrace
import Fault66DirectSampledTrace

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000
set_option linter.constructorNameAsVariable false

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
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66ScalarSamplerChoice
open Cryptopals.Fault66DirectSampledTrace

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

theorem sampled_good_world_stops
    (frame : SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    (key : Fin (order - 1))
    (table : Fin 256 → Fin (2 * 2 ^ 124))
    (world : EventFunctions Event)
    (fresh : key ∉ priorCollisions frame)
    (inFiber : table ∈ keyTables key)
    (good : world ∈ candidateGoodWorlds frame Event key) :
    sourceKeep frame
      (hostIndex frame (sampledKey table) world.val) = false := by
  have stopAtKey : sourceKeep frame
      (hostIndex frame key world.val) = false := by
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
    change continues frame.known (fullBits frame) frame.targeted
      (priorCollisions frame) (hostIndex frame key world.val) = false
    rw [indexed]
    exact included_good_stops frame.known (fullBits frame)
      frame.targeted (priorCollisions frame) witness
  have sampledIsKey : sampledKey table = key := by
    have first : Cryptopals.Rsa39FirstPrimeLaw.firstGood goodRaw
        (List.ofFn table) = some (rawOfKey key) := by
      simp only [keyTables, Cryptopals.Rsa39FirstPrimeLaw.outputEvent,
        Finset.mem_filter, Finset.mem_univ, true_and] at inFiber
      exact inFiber
    have goodEq : goodRaw = Cryptopals.Fault66DirectSampledTrace.good := by
      funext raw
      change decide (raw.val % (2 * 2 ^ 124) < order - 1) =
        decide (raw.val < order - 1)
      rw [Nat.mod_eq_of_lt raw.isLt]
    have chosen : chosenRaw table = some (rawOfKey key) := by
      change Cryptopals.Rsa39FirstPrimeLaw.firstGood
        Cryptopals.Fault66DirectSampledTrace.good (List.ofFn table) =
          some (rawOfKey key)
      rw [← goodEq]
      exact first
    apply Fin.ext
    simpa only [rawOfKey] using
      sampled_key_matches_first_good table (rawOfKey key) chosen
  have selected : key = sampledKey table := sampledIsKey.symm
  exact Eq.ndrec
    (motive := fun chosen : Fin (order - 1) =>
      sourceKeep frame (hostIndex frame chosen world.val) = false)
    stopAtKey selected

end Cryptopals.Fault66FreshGoodIndexBridge
