import Fault66ActualNativeStreamCoupling
import Fault66IndexedNativeVisitFreshness
import FiniteAdaptiveStreamReplay

set_option autoImplicit false
set_option Elab.async false

/-! The run-specific observed-history schedule meets the distinct-slot and
    finite-range conditions needed for causal sequential-source replay. -/
namespace Cryptopals.Fault66ActualNativeVisitFreshness

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ActualGoodPairChild
open Cryptopals.Fault66ActualNativeStreamCoupling
open Cryptopals.Fault66IndexedNativeVisitFreshness
open Cryptopals.FiniteAdaptiveStreamReplay

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable

theorem actual_native_visits_nodup
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) :
    (actualNativeVisits templates full raw world).Nodup := by
  rw [actual_native_visits_eq_indexed]
  exact indexed_native_visits_nodup
    (actualFrames templates full raw world)
    (fun slot (_ : Unit) => raw slot) (fun _ => world) full ()

theorem actual_native_visits_in_allocated_range
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) :
    ∀ index ∈ actualNativeVisits templates full raw world,
      index < requests := by
  intro index visited
  obtain ⟨stage, trial, equal⟩ :=
    actual_visit_is_reserved_slot templates full raw world
      index visited
  rw [equal]
  exact (Cryptopals.Fault66DirectSampledTrace.slot stage trial).isLt

theorem actual_schedule_admits_causal_replay
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (next : List RawTable → Option Nat)
    (fallback : Nat → RawTable) (values : List RawTable)
    (causalSchedule : visitsFromValues next [] values =
      actualNativeVisits templates full raw world) :
    ∃ assigned : Fin requests → RawTable,
      visitsFromOracle next
          (Cryptopals.FiniteVisitAssignment.atFin assigned fallback)
          [] values.length = actualNativeVisits templates full raw world ∧
      (actualNativeVisits templates full raw world).map
          (Cryptopals.FiniteVisitAssignment.atFin assigned fallback) =
        values.take (actualNativeVisits templates full raw world).length ∧
      ∀ slot : Fin requests,
        slot.val ∉ actualNativeVisits templates full raw world →
          assigned slot = fallback slot.val := by
  have distinct : (visitsFromValues next [] values).Nodup := by
    rw [causalSchedule]
    exact actual_native_visits_nodup templates full raw world
  have within : ∀ index ∈ visitsFromValues next [] values,
      index < requests := by
    intro index member
    exact actual_native_visits_in_allocated_range
      templates full raw world index (causalSchedule ▸ member)
  obtain ⟨assigned, replay, outputs, untouched⟩ :=
    sequential_values_admit_finite_indexed_replay next fallback
      [] values distinct within
  exact ⟨assigned, causalSchedule ▸ replay,
    causalSchedule ▸ outputs, fun slot absent =>
      untouched slot (by simpa only [causalSchedule] using absent)⟩

end Cryptopals.Fault66ActualNativeVisitFreshness
