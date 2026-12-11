import Fault66IndexedCompletedStageFiber

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Expand the actual modeled completed-history array at one indexed stage
into the direct trace and first-success form used by the source-fiber theorem. -/
namespace Cryptopals.Fault66ActualCompletedStageForm

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66FirstSuccessHost
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66SourceTrialBridge

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

theorem completed_history_at_stage_direct {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (full : List Bool)
    (run : Ω) (stage : Fin 123) :
    let keys := sampledKeys draws run stage
    let trace := hostTrace (frames stage) keys (worlds run) attempts []
    let used := (firstSuccessSplit
      (fun point => classify (faultOf (worlds run)) point
        (full.take stage.val))
      (fun point => oracle (faultOf (worlds run)) point point full)
      (pathPoints (hostPoint keys) [] trace)).1
    completedHistory frames draws worlds full run stage =
      trace.take used.length := by
  intro keys trace used
  unfold completedHistory indexedLazyPoints consumedPoints
  rw [indexed_points_at_stage]
  unfold stageTarget stageObserve
  simp only [stage.isLt, ite_true]
  rfl

end Cryptopals.Fault66ActualCompletedStageForm
