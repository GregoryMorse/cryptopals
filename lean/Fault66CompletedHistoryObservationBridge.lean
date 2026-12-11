import Fault66ActualCompletedHistory
import Fault66FirstSuccessObservationInvariance

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A stage's actual consumed history is invariant when the two complete
indexed traces and point lists agree and target/observation results agree on
the points consumed by the first run. This interface deliberately requires
no agreement on unread candidate points. The next source-fiber proof must
derive these hypotheses from prior raw tables and proposed output pairs. -/
namespace Cryptopals.Fault66CompletedHistoryObservationBridge

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66FirstSuccessHost
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66FirstSuccessObservationInvariance

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

theorem completed_history_eq_of_consumed_observation_agreement
    {Ω : Type*}
    (firstFrames secondFrames : Fin 123 → List Nat → SourceFrame)
    (firstDraws secondDraws : Fin requests → Ω → RawTable)
    (firstWorlds secondWorlds : Ω → World)
    (fullBits : List Bool) (run : Ω) (stage : Fin 123)
    (traceEq : indexedTrace firstFrames firstDraws firstWorlds run stage =
      indexedTrace secondFrames secondDraws secondWorlds run stage)
    (pointsEq : indexedPoints firstFrames firstDraws firstWorlds
        run stage.val =
      indexedPoints secondFrames secondDraws secondWorlds
        run stage.val)
    (agree : ∀ point ∈ indexedLazyPoints firstFrames firstDraws
      firstWorlds fullBits run stage.val,
      stageTarget (fun sample => faultOf (firstWorlds sample))
        (fun index => fullBits.take index) run stage.val point =
        stageTarget (fun sample => faultOf (secondWorlds sample))
          (fun index => fullBits.take index) run stage.val point ∧
      stageObserve (fun sample => faultOf (firstWorlds sample))
        fullBits run stage.val point =
        stageObserve (fun sample => faultOf (secondWorlds sample))
          fullBits run stage.val point) :
    completedHistory firstFrames firstDraws firstWorlds fullBits run stage =
      completedHistory secondFrames secondDraws secondWorlds fullBits run stage := by
  have consumedEq :
      indexedLazyPoints firstFrames firstDraws firstWorlds fullBits
        run stage.val =
      indexedLazyPoints secondFrames secondDraws secondWorlds fullBits
        run stage.val := by
    unfold indexedLazyPoints consumedPoints
    rw [pointsEq]
    exact congrArg Prod.fst
      (first_success_split_eq_of_consumed_agreement
        (stageTarget (fun sample => faultOf (firstWorlds sample))
          (fun index => fullBits.take index) run stage.val)
        (stageTarget (fun sample => faultOf (secondWorlds sample))
          (fun index => fullBits.take index) run stage.val)
        (stageObserve (fun sample => faultOf (firstWorlds sample))
          fullBits run stage.val)
        (stageObserve (fun sample => faultOf (secondWorlds sample))
          fullBits run stage.val)
        (indexedPoints secondFrames secondDraws secondWorlds
          run stage.val)
        (by simpa only [indexedLazyPoints, consumedPoints,
            pointsEq] using agree))
  unfold completedHistory
  rw [traceEq, consumedEq]

end Cryptopals.Fault66CompletedHistoryObservationBridge
