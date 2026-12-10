import Fault66FullLoopCounts
import Fault66IndexedTapeLength

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The 123-stage short-circuit counter model instantiated with the indexed
125-bit source. Stages outside the prescribed range have an empty tape. -/
namespace Cryptopals.Fault66IndexedFullLoopCounts

open Cryptopals.FaultOracle
open Cryptopals.Fault66BoundedStageControl
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66FullLoopCounts

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem indexed_point_cap {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Nat) :
    (indexedPoints frames draws worlds run stage).length ≤ attempts := by
  by_cases inside : stage < 123
  · let slot : Fin 123 := ⟨stage, inside⟩
    simpa only [slot] using
      Nat.le_of_eq (indexed_points_length frames draws worlds run slot)
  · simp [indexedPoints, inside]

theorem indexed_full_loop_result {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World)
    (target : Ω → Nat → Point → Option Bool)
    (observe : Ω → Nat → Point → Bool)
    (base publicPoint : Point) (run : Ω) :
    (recoverScalarWithCounts (indexedPoints frames draws worlds run)
      (target run) (observe run) base publicPoint).1 =
      recoverScalar (indexedPoints frames draws worlds run)
        (target run) (observe run) base publicPoint :=
  recover_scalar_with_counts_result _ _ _ _ _

theorem indexed_full_loop_work {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World)
    (target : Ω → Nat → Point → Option Bool)
    (observe : Ω → Nat → Point → Bool)
    (base publicPoint : Point) (run : Ω) :
    (recoverScalarWithCounts (indexedPoints frames draws worlds run)
      (target run) (observe run) base publicPoint).2.2 ≤
      (recoverScalarWithCounts (indexedPoints frames draws worlds run)
        (target run) (observe run) base publicPoint).2.1 ∧
    (recoverScalarWithCounts (indexedPoints frames draws worlds run)
      (target run) (observe run) base publicPoint).2.1 ≤
        123 * attempts := by
  exact recover_scalar_with_counts_bounds _ _ _ base publicPoint
    attempts (indexed_point_cap frames draws worlds run)

end Cryptopals.Fault66IndexedFullLoopCounts
