import Fault66ActualNativeStreamCoupling
import Fault66ActualSourceResultTransfer
import Fault66NativeModeledHostResult

set_option autoImplicit false
set_option Elab.async false

/-! Whole source-shaped 123-stage result and counters for the actual
    observed-history frames. This formalizes the control loop after its point,
    target and observation arguments have been supplied; the literal language
    implementations must still be mapped to those arguments. -/
namespace Cryptopals.Fault66ActualNativeResult

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66ActualNativeStreamCoupling
open Cryptopals.Fault66ActualSourceResultTransfer
open Cryptopals.Fault66ActualHostEventCoverage
open Cryptopals.Fault66NativeLoopSchedule
open Cryptopals.Fault66NativeModeledHostResult
open Cryptopals.Fault66IndexedNativeStreamCoupling

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World

noncomputable def actualNativeScalarResult
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (base publicPoint : Point)
    (source : Source) : Option Nat × Nat × Nat :=
  nativeScalarResult
    (actualLazyPoints templates full source.1 source.2)
    (actualTarget source.2 full)
    (actualObserve source.2 full) base publicPoint

noncomputable def actualNativeHostResult
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (base publicPoint : Point)
    (source : Source) : Option Nat :=
  if syntheticAbort source then none else
    (actualNativeScalarResult templates full base publicPoint source).1

theorem actual_native_host_eq_ideal
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (base publicPoint : Point)
    (source : Source) :
    actualNativeHostResult templates full base publicPoint source =
      idealHostResult templates full syntheticAbort
        base publicPoint source := by
  change nativeModeledHostResult syntheticAbort
      (fun sample => actualLazyPoints templates full sample.1 sample.2)
      (fun sample => actualTarget sample.2 full)
      (fun sample => actualObserve sample.2 full)
      base publicPoint source =
    Cryptopals.Fault66FiniteHostCoverage.modeledHostResult syntheticAbort
      (fun sample => actualLazyPoints templates full sample.1 sample.2)
      (fun sample => actualTarget sample.2 full)
      (fun sample => actualObserve sample.2 full)
      base publicPoint source
  exact native_modeled_eq_modeled syntheticAbort _ _ _
    base publicPoint source

theorem actual_native_candidate_count_eq_visited_tables
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (base publicPoint : Point)
    (source : Source) :
    (actualNativeScalarResult templates full base publicPoint source).2.1 =
      (actualVisitedTables templates full source.1 source.2).length := by
  simpa only [actualNativeScalarResult, actualLazyPoints,
    actualTarget, actualObserve,
    actual_visited_tables_eq_indexed] using
    (indexed_visited_table_count_eq_native
      (Cryptopals.Fault66ActualGoodPairChild.actualFrames
        templates full source.1 source.2)
      (fun slot (_ : Unit) => source.1 slot) (fun _ => source.2)
      full () base publicPoint).symm

end Cryptopals.Fault66ActualNativeResult
