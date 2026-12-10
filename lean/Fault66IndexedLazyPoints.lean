import Fault66FirstSuccessHost
import Fault66IndexedTapeLength
import Fault66ConcreteObservationLaw

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The on-demand host consumes the indexed candidate list through its
first accepted observation, or the complete stage budget on failure. -/
namespace Cryptopals.Fault66IndexedLazyPoints

open Cryptopals.FaultOracle
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66FirstSuccessHost

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

noncomputable def indexedLazyPoints {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool) :
    Ω → Nat → List Point :=
  consumedPoints (indexedPoints frames draws worlds)
    (stageTarget (fun run => faultOf (worlds run))
      (fun index => fullBits.take index))
    (stageObserve (fun run => faultOf (worlds run)) fullBits)

theorem indexed_lazy_equals_eager_result {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (samplerFailed : Ω → Bool) (base publicPoint : Point)
    (run : Ω) :
    modeledHostResult samplerFailed
      (indexedLazyPoints frames draws worlds fullBits)
      (stageTarget (fun run => faultOf (worlds run))
        (fun index => fullBits.take index))
      (stageObserve (fun run => faultOf (worlds run)) fullBits)
      base publicPoint run =
    modeledHostResult samplerFailed
      (indexedPoints frames draws worlds)
      (stageTarget (fun run => faultOf (worlds run))
        (fun index => fullBits.take index))
      (stageObserve (fun run => faultOf (worlds run)) fullBits)
      base publicPoint run := by
  exact first_success_modeled_result_eq samplerFailed
    (indexedPoints frames draws worlds)
    (stageTarget (fun run => faultOf (worlds run))
      (fun index => fullBits.take index))
    (stageObserve (fun run => faultOf (worlds run)) fullBits)
    base publicPoint run

theorem indexed_lazy_stage_bound {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123) :
    (indexedLazyPoints frames draws worlds fullBits run stage.val).length ≤
      attempts := by
  calc
    (indexedLazyPoints frames draws worlds fullBits run stage.val).length ≤
        (indexedPoints frames draws worlds run stage.val).length :=
      consumed_length_le
        (indexedPoints frames draws worlds)
        (stageTarget (fun run => faultOf (worlds run))
          (fun index => fullBits.take index))
        (stageObserve (fun run => faultOf (worlds run)) fullBits)
        run stage.val
    _ = attempts := indexed_points_length frames draws worlds run stage

theorem indexed_lazy_completed_or_exhausted {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123) :
    (scan
      (stageTarget (fun sample => faultOf (worlds sample))
        (fun index => fullBits.take index) run stage.val)
      (stageObserve (fun sample => faultOf (worlds sample))
        fullBits run stage.val)
      (indexedLazyPoints frames draws worlds fullBits run stage.val)).isSome ∨
      (indexedLazyPoints frames draws worlds fullBits run stage.val).length =
        attempts := by
  have completed := consumed_completed
    (indexedPoints frames draws worlds)
    (stageTarget (fun sample => faultOf (worlds sample))
      (fun index => fullBits.take index))
    (stageObserve (fun sample => faultOf (worlds sample)) fullBits)
    run stage.val
  rcases completed with hit | exhausted
  · exact Or.inl hit
  · exact Or.inr (exhausted.trans
      (indexed_points_length frames draws worlds run stage))

end Cryptopals.Fault66IndexedLazyPoints
