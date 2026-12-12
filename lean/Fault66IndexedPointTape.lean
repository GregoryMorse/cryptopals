import Fault66CausalActualVisitBridge
import Fault66CausalTableController
import Fault66IndexedNativeStreamCoupling
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Each point in the full indexed stage tape is the scalar point sampled
    from that stage/trial's reserved raw table. The choice-tree index and
    output function can affect the path labels, but not this point identity. -/
namespace Cryptopals.Fault66IndexedPointTape

open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedNativeStreamCoupling
open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66CurveInputInjective

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem path_points_host_trace_eq_sampled {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123)
    (remaining : Nat) (history : List Nat)
    (bounded : history.length + remaining ≤ attempts) :
    pathPoints (indexedPointOf draws run stage) history
        (hostTrace (frames stage) (sampledKeys draws run stage)
          (worlds run) remaining history) =
      (List.range' history.length remaining).map
        (fun trial => sampledPoint
          (visitTable draws run (stage.val * attempts + trial))) := by
  induction remaining generalizing history with
  | zero => simp [pathPoints, hostTrace, List.range']
  | succ previous ih =>
      have short : history.length < attempts := by omega
      let index := hostIndex (frames stage history)
        (sampledKeys draws run stage history) (worlds run)
      have nextBound : (history ++ [index.val]).length + previous ≤ attempts := by
        simp only [List.length_append, List.length_singleton]
        omega
      have pointEq :
          indexedPointOf draws run stage history index.val =
            sampledPoint (visitTable draws run
              (stage.val * attempts + history.length)) := by
        simp only [indexedPointOf, hostPoint, sampledPoint]
        rw [sampled_keys_at draws run stage history short]
        exact congrArg scalarPoint
          (congrArg sampledKey
            (visit_table_at_slot draws run stage ⟨history.length, short⟩).symm)
      change
        indexedPointOf draws run stage history index.val ::
          pathPoints (indexedPointOf draws run stage)
            (history ++ [index.val])
            (hostTrace (frames stage) (sampledKeys draws run stage)
              (worlds run) previous (history ++ [index.val])) =
        sampledPoint (visitTable draws run
          (stage.val * attempts + history.length)) ::
          (List.range' (history.length + 1) previous).map
            (fun trial => sampledPoint
              (visitTable draws run (stage.val * attempts + trial)))
      rw [pointEq]
      simpa only [List.length_append, List.length_singleton,
        Nat.add_zero] using
          congrArg (List.cons (sampledPoint (visitTable draws run
            (stage.val * attempts + history.length))))
            (ih (history ++ [index.val]) nextBound)

theorem indexed_points_eq_sampled_table_map {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123) :
    indexedPoints frames draws worlds run stage.val =
      (List.range attempts).map
        (fun trial => sampledPoint
          (visitTable draws run (stage.val * attempts + trial))) := by
  rw [indexed_points_at_stage]
  simpa only [indexedTrace, List.range_eq_range', List.length_nil] using
    path_points_host_trace_eq_sampled frames draws worlds run
      stage attempts [] (by simp)

end Cryptopals.Fault66IndexedPointTape
