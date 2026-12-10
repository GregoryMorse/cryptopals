import Fault66FirstSuccessCost
import Fault66IndexedTapeLength

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Candidate and oracle-query counts for the complete indexed point source
when scanned on demand. This prices the short-circuit model, including a
stage that exhausts without a successful observation. -/
namespace Cryptopals.Fault66IndexedScanCost

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66FirstSuccessCost

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem indexed_stage_scan_counts {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World)
    (target : Ω → Nat → Point → Option Bool)
    (observe : Ω → Nat → Point → Bool)
    (run : Ω) (stage : Fin 123) :
    (scanWithCounts (target run stage.val) (observe run stage.val)
      (indexedPoints frames draws worlds run stage.val)).2.2 ≤
      (scanWithCounts (target run stage.val) (observe run stage.val)
        (indexedPoints frames draws worlds run stage.val)).2.1 ∧
    (scanWithCounts (target run stage.val) (observe run stage.val)
      (indexedPoints frames draws worlds run stage.val)).2.1 ≤
        attempts := by
  have bounds := scan_with_counts_bounds
    (target run stage.val) (observe run stage.val)
    (indexedPoints frames draws worlds run stage.val)
  rw [indexed_points_length frames draws worlds run stage] at bounds
  exact bounds

theorem indexed_all_stage_scan_counts {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World)
    (target : Ω → Nat → Point → Option Bool)
    (observe : Ω → Nat → Point → Bool)
    (run : Ω) :
    (∑ stage : Fin 123,
      (scanWithCounts (target run stage.val) (observe run stage.val)
        (indexedPoints frames draws worlds run stage.val)).2.1) ≤
      123 * attempts ∧
    (∑ stage : Fin 123,
      (scanWithCounts (target run stage.val) (observe run stage.val)
        (indexedPoints frames draws worlds run stage.val)).2.2) ≤
      (∑ stage : Fin 123,
        (scanWithCounts (target run stage.val) (observe run stage.val)
          (indexedPoints frames draws worlds run stage.val)).2.1) := by
  constructor
  · calc
      (∑ stage : Fin 123,
        (scanWithCounts (target run stage.val) (observe run stage.val)
          (indexedPoints frames draws worlds run stage.val)).2.1) ≤
          ∑ _stage : Fin 123, attempts := by
            apply Finset.sum_le_sum
            intro stage _
            exact (indexed_stage_scan_counts frames draws worlds target
              observe run stage).2
      _ = 123 * attempts := by simp
  · apply Finset.sum_le_sum
    intro stage _
    exact (indexed_stage_scan_counts frames draws worlds target
      observe run stage).1

end Cryptopals.Fault66IndexedScanCost
