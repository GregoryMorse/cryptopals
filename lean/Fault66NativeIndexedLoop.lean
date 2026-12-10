import Fault66NativeLoopSchedule
import Fault66IndexedFullLoopCounts

set_option autoImplicit false
set_option Elab.async false

/-! Instantiate the tail-recursive 123-stage host control with the indexed
candidate source. Actual Python/C# point and observation correspondence and
the physical source law remain separate obligations. -/
namespace Cryptopals.Fault66NativeIndexedLoop

open Cryptopals.FaultOracle
open Cryptopals.Fault66BoundedStageControl
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66FullLoopCounts
open Cryptopals.Fault66IndexedFullLoopCounts
open Cryptopals.Fault66NativeLoopSchedule

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem indexed_native_result {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World)
    (target : Ω → Nat → Point → Option Bool)
    (observe : Ω → Nat → Point → Bool)
    (base publicPoint : Point) (run : Ω) :
    (nativeScalarResult (indexedPoints frames draws worlds run)
      (target run) (observe run) base publicPoint).1 =
      recoverScalar (indexedPoints frames draws worlds run)
        (target run) (observe run) base publicPoint := by
  rw [native_scalar_result_eq_counted]
  exact indexed_full_loop_result frames draws worlds target observe
    base publicPoint run

theorem indexed_native_work {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World)
    (target : Ω → Nat → Point → Option Bool)
    (observe : Ω → Nat → Point → Bool)
    (base publicPoint : Point) (run : Ω) :
    (nativeScalarResult (indexedPoints frames draws worlds run)
      (target run) (observe run) base publicPoint).2.2 ≤
      (nativeScalarResult (indexedPoints frames draws worlds run)
        (target run) (observe run) base publicPoint).2.1 ∧
    (nativeScalarResult (indexedPoints frames draws worlds run)
      (target run) (observe run) base publicPoint).2.1 ≤
        123 * attempts := by
  exact native_scalar_result_work
    (indexedPoints frames draws worlds run)
    (target run) (observe run) base publicPoint attempts
    (indexed_point_cap frames draws worlds run)

end Cryptopals.Fault66NativeIndexedLoop
