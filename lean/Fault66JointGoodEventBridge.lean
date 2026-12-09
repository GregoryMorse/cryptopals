import Fault66FreshGoodIndexBridge
import Fault66JointTableMeasure

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option linter.constructorNameAsVariable false

/-! Membership in the counted joint event entails a stopping sampled
choice. The source distribution and recorded prefix remain separate. -/
namespace Cryptopals.Fault66JointGoodEventBridge

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66FreshGoodIndexBridge
open Cryptopals.Fault66JointTableMeasure

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

noncomputable def eligibleKeys (frame : SourceFrame) :
    Finset (Fin (order - 1)) := by
  classical
  exact Finset.univ.filter (fun key => key ∉ priorCollisions frame)

attribute [local irreducible]
  Cryptopals.Fault66DirectConstructedTrace.hostIndex
  Cryptopals.Fault66DirectSampledTrace.sampledKey
  Cryptopals.Fault66CurveFreshFunctionLaw.candidateGoodWorlds
  Cryptopals.Fault66DirectChoiceTree.sourceKeep
  Cryptopals.Fault66JointTableMeasure.jointEvent
  Cryptopals.Fault66AcceptedTableMixture.keyTables
  Cryptopals.Fault66SourceTrialBridge.priorCollisions

theorem joint_good_world_stops
    (frame : SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    (table : RawTable) (world : EventFunctions Event)
    (good : (table, world) ∈
      jointEvent (eligibleKeys frame)
        (candidateGoodWorlds frame Event)) :
    sourceKeep frame
      (hostIndex frame (sampledKey table) world.val) = false := by
  classical
  have parts : ∃ key ∈ eligibleKeys frame,
      table ∈ keyTables key ∧
        world ∈ candidateGoodWorlds frame Event key :=
    (joint_event_mem_iff (eligibleKeys frame)
      (candidateGoodWorlds frame Event) table world).mp good
  obtain ⟨key, selected, fiber, goodWorld⟩ := parts
  have fresh : key ∉ priorCollisions frame := by
    have raw := selected
    simp only [eligibleKeys, Finset.mem_filter, Finset.mem_univ,
      true_and] at raw
    exact raw
  have stopFiber : ∀ (candidate : Fin (order - 1))
      (draws : RawTable) (outcome : EventFunctions Event),
      candidate ∉ priorCollisions frame →
      draws ∈ keyTables candidate →
      outcome ∈ candidateGoodWorlds frame Event candidate →
      sourceKeep frame
        (hostIndex frame (sampledKey draws) outcome.val) = false :=
    sampled_good_world_stops frame Event
  exact stopFiber key table world fresh fiber goodWorld

end Cryptopals.Fault66JointGoodEventBridge
