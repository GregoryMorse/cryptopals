import Fault66CausalScanBridge
import Fault66ActualNativeStreamCoupling

set_option autoImplicit false
set_option Elab.async false

/-! Specialize the generic online point-stream visit theorem to the
    source-dependent Challenge 66 scanner. This identifies the causal
    point controller's slots with the already audited native visit list. -/
namespace Cryptopals.Fault66CausalActualVisitBridge

open Cryptopals.Fault66CausalScanBridge
open Cryptopals.Fault66CausalPointController
open Cryptopals.FiniteAdaptiveStreamReplay
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66ActualNativeStreamCoupling
open Cryptopals.Fault66ActualGoodPairChild
open Cryptopals.Fault66IndexedLazyPoints

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable

theorem actual_causal_point_visits_eq_native
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) :
    visitsFromValues
        (nextSlot (actualTarget world full) (actualObserve world full)) []
        (nativePointStream (actualLazyPoints templates full raw world)
          (actualTarget world full) (actualObserve world full) 123 0) =
      actualNativeVisits templates full raw world := by
  unfold actualNativeVisits
  apply initial_native_point_stream_visits
  intro stage inRange
  simpa only [actualLazyPoints] using
    indexed_lazy_stage_bound
      (actualFrames templates full raw world)
      (fun slot (_ : Unit) => raw slot) (fun _ => world)
      full () ⟨stage, inRange⟩

end Cryptopals.Fault66CausalActualVisitBridge
