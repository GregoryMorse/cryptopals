import Fault66NativeVisitFreshness
import Fault66IndexedNativeVisitSchedule

set_option autoImplicit false
set_option Elab.async false

/-! Distinct chronological raw-table slots for the complete indexed 125-bit
candidate model. The law of fresh table contents remains a separate premise. -/
namespace Cryptopals.Fault66IndexedNativeVisitFreshness

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66IndexedNativeVisitSchedule
open Cryptopals.Fault66NativeVisitFreshness

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem indexed_native_visits_pairwise {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool) (run : Ω) :
    (indexedNativeVisits frames draws worlds fullBits run).Pairwise
      (· < ·) := by
  unfold indexedNativeVisits
  exact native_visits_pairwise
    (indexedLazyPoints frames draws worlds fullBits run)
    (stageTarget (fun sample => faultOf (worlds sample))
      (fun index => fullBits.take index) run)
    (stageObserve (fun sample => faultOf (worlds sample))
      fullBits run)
    (indexed_lazy_point_cap_all frames draws worlds fullBits run)
    123 0

theorem indexed_native_visits_nodup {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool) (run : Ω) :
    (indexedNativeVisits frames draws worlds fullBits run).Nodup := by
  exact (indexed_native_visits_pairwise frames draws worlds
    fullBits run).nodup

end Cryptopals.Fault66IndexedNativeVisitFreshness
