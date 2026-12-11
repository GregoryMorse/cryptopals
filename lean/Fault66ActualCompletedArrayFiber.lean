import Fault66ActualCompletedStageForm

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A family of exact stage-fiber agreements transports the actual modeled
completed-history array across two full indexed sources. The premise is
indexed by each stage's actual first-run consumed prefix. This theorem does
not itself assert that a particular reached event supplies those agreements
or prove a conditional distribution. -/
namespace Cryptopals.Fault66ActualCompletedArrayFiber

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66ActualCompletedStageForm
open Cryptopals.Fault66IndexedCompletedStageFiber
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable

theorem actual_completed_arrays_eq_of_stage_fibers
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full) :
    let firstDraws : Fin requests → Unit → RawTable :=
      fun sourceSlot _ => firstRaw sourceSlot
    let secondDraws : Fin requests → Unit → RawTable :=
      fun sourceSlot _ => secondRaw sourceSlot
    let firstWorlds : Unit → World := fun _ => firstWorld
    let secondWorlds : Unit → World := fun _ => secondWorld
    let firstCompleted :=
      completedHistory templates firstDraws firstWorlds full ()
    let secondCompleted :=
      completedHistory templates secondDraws secondWorlds full ()
    let firstBound : ∀ previous,
      (firstCompleted previous).length ≤ attempts :=
      completed_history_bound templates firstDraws firstWorlds full ()
    let firstFrames := globalFrames templates (sourceKeys firstRaw)
      firstCompleted firstBound
    (∀ stage : Fin 123,
      let trace := hostTrace (firstFrames stage)
        (sourceKeys firstRaw stage) firstWorld attempts []
      let used := (firstSuccessSplit
        (fun point => classify (faultOf firstWorld) point
          (full.take stage.val))
        (fun point => oracle (faultOf firstWorld) point point full)
        (pathPoints (hostPoint (sourceKeys firstRaw stage)) [] trace)).1
      priorRawView stage used.length firstRaw =
        priorRawView stage used.length secondRaw ∧
      ∀ input ∈ priorQuerySet templates stage used.length
        firstCompleted (trace.take used.length)
        (priorRawView stage used.length firstRaw),
        firstWorld input = secondWorld input) →
    firstCompleted = secondCompleted := by
  intro firstDraws secondDraws firstWorlds secondWorlds
    firstCompleted secondCompleted firstBound firstFrames fiber
  funext stage
  let firstKeys := sourceKeys firstRaw
  let secondKeys := sourceKeys secondRaw
  let secondFrames := globalFrames templates secondKeys
    firstCompleted firstBound
  let firstTrace := hostTrace (firstFrames stage)
    (firstKeys stage) firstWorld attempts []
  let secondTrace := hostTrace (secondFrames stage)
    (secondKeys stage) secondWorld attempts []
  let firstUsed := (firstSuccessSplit
    (fun point => classify (faultOf firstWorld) point
      (full.take stage.val))
    (fun point => oracle (faultOf firstWorld) point point full)
    (pathPoints (hostPoint (firstKeys stage)) [] firstTrace)).1
  let secondUsed := (firstSuccessSplit
    (fun point => classify (faultOf secondWorld) point
      (full.take stage.val))
    (fun point => oracle (faultOf secondWorld) point point full)
    (pathPoints (hostPoint (secondKeys stage)) [] secondTrace)).1
  have firstInvariant := completed_history_global_frames_eq
    templates firstDraws firstWorlds full () firstCompleted firstBound
  have secondInvariant := completed_history_global_frames_eq
    templates secondDraws secondWorlds full () firstCompleted firstBound
  have firstDirect := completed_history_at_stage_direct
    firstFrames firstDraws firstWorlds full () stage
  have secondDirect := completed_history_at_stage_direct
    secondFrames secondDraws secondWorlds full () stage
  have firstEq : firstCompleted stage =
      firstTrace.take firstUsed.length := by
    calc
      firstCompleted stage =
          completedHistory firstFrames firstDraws firstWorlds
            full () stage := (congrFun firstInvariant stage).symm
      _ = firstTrace.take firstUsed.length := firstDirect
  have secondEq : secondCompleted stage =
      secondTrace.take secondUsed.length := by
    calc
      secondCompleted stage =
          completedHistory secondFrames secondDraws secondWorlds
            full () stage := (congrFun secondInvariant stage).symm
      _ = secondTrace.take secondUsed.length := secondDirect
  have stageFiber := fiber stage
  have samePrior : priorRawView stage firstUsed.length firstRaw =
      priorRawView stage firstUsed.length secondRaw := stageFiber.1
  have agree : ∀ input ∈ priorQuerySet templates stage firstUsed.length
      firstCompleted (firstTrace.take firstUsed.length)
        (priorRawView stage firstUsed.length firstRaw),
      firstWorld input = secondWorld input := stageFiber.2
  have stageEq : firstTrace.take firstUsed.length =
      secondTrace.take secondUsed.length :=
    completed_stage_eq_of_prior_raw_and_revealed_outputs
      templates firstRaw secondRaw firstCompleted firstBound stage
      (full.take stage.val) full (templateKnown stage)
      (templateFull stage) firstWorld secondWorld samePrior agree
  exact firstEq.trans (stageEq.trans secondEq.symm)

end Cryptopals.Fault66ActualCompletedArrayFiber
