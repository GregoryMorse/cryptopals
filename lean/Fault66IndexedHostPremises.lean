import Fault66IndexedRawTrace
import Fault66PrefixChildPartition

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The indexed source tape gives the exact point list and recorded path
consumed by the direct host model. Source laws and actual native-loop
correspondence remain separate. -/
namespace Cryptopals.Fault66IndexedHostPremises

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectConsumedPath
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66FiniteHostCoverage

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

noncomputable def indexedTrace {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123) : List Nat :=
  hostTrace (frames stage) (sampledKeys draws run stage)
    (worlds run) attempts []

noncomputable def indexedPointOf {Ω : Type*}
    (draws : Fin requests → Ω → RawTable)
    (run : Ω) (stage : Fin 123)
    (history : List Nat) (index : Nat) : Point :=
  hostPoint (sampledKeys draws run stage) history index

noncomputable def indexedPoints {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Nat) : List Point :=
  if inRange : stage < 123 then
    pathPoints (indexedPointOf draws run ⟨stage, inRange⟩) []
      (indexedTrace frames draws worlds run ⟨stage, inRange⟩)
  else []

theorem indexed_points_at_stage {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123) :
    indexedPoints frames draws worlds run stage.val =
      pathPoints (indexedPointOf draws run stage) []
        (indexedTrace frames draws worlds run stage) := by
  simp only [indexedPoints, stage.isLt, dite_true]

theorem indexed_trace_realized {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123) :
    RecordedRealization (frames stage)
      (indexedPointOf draws run stage) (faultOf (worlds run))
      attempts [] (indexedTrace frames draws worlds run stage) := by
  exact sampled_trace_realized frames draws run stage (worlds run)
    attempts []

theorem indexed_trace_terminal {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123) :
    run ∈ prefixEvent
      (fun sample => indexedTrace frames draws worlds sample stage)
      (indexedTrace frames draws worlds run stage) := by
  exact ⟨[], by simp⟩

end Cryptopals.Fault66IndexedHostPremises
