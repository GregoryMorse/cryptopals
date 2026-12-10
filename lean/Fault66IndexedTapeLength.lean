import Fault66IndexedHostPremises

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The complete indexed source tape has exactly the configured number of
candidate points at each stage. -/
namespace Cryptopals.Fault66IndexedTapeLength

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66IndexedHostPremises

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem host_trace_length (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (Cryptopals.ConcreteCurve.challenge60Order - 1))
    (world : World) (remaining : Nat) (history : List Nat) :
    (hostTrace frames keys world remaining history).length = remaining := by
  induction remaining generalizing history with
  | zero => rfl
  | succ previous ih =>
      simp only [hostTrace, List.length_cons]
      exact congrArg Nat.succ (ih _)

theorem path_points_length {G : Type}
    (pointOf : List Nat → Nat → G)
    (history path : List Nat) :
    (pathPoints pointOf history path).length = path.length := by
  induction path generalizing history with
  | nil => rfl
  | cons index rest ih =>
      simp only [pathPoints, List.length_cons]
      exact congrArg Nat.succ (ih _)

theorem indexed_points_length {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123) :
    (indexedPoints frames draws worlds run stage.val).length = attempts := by
  rw [indexed_points_at_stage]
  rw [path_points_length]
  exact host_trace_length (frames stage)
    (sampledKeys draws run stage) (worlds run) attempts []

end Cryptopals.Fault66IndexedTapeLength
