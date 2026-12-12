import Fault66FirstMissingStage
import Fault66NativeReachedPrefix
import Fault66IndexedTapeLength

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A first empty stage consumes its complete indexed tape and is therefore
an actually reached full-stage trace, with all earlier stages successful. -/
namespace Cryptopals.Fault66FirstMissingReached

open Cryptopals.FaultOracle
open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66FirstMissingStage
open Cryptopals.Fault66NativeReachedPrefix
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66SourceTrialBridge

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem empty_scan_counts_entire_tape {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) (empty : scan target observe tape = none) :
    (scanWithCounts target observe tape).2.1 = tape.length := by
  induction tape with
  | nil => rfl
  | cons point rest ih =>
      cases classified : target point with
      | none =>
          have tail : scan target observe rest = none := by
            simpa [scan, classified] using empty
          simp [scanWithCounts, classified, ih tail]
      | some bit =>
          cases accepted : observe point with
          | false =>
              have tail : scan target observe rest = none := by
                simpa [scan, classified, accepted] using empty
              simp [scanWithCounts, classified, accepted, ih tail]
          | true => simp [scan, classified, accepted] at empty

theorem indexed_first_empty_reaches_full_trace {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (full : List Bool)
    (run : Ω) (stage : Fin 123)
    (prior : ∀ earlier : Fin 123, earlier.val < stage.val →
      ∃ bit, scan
        (stageTarget (fun sample => faultOf (worlds sample))
          (fun index => full.take index) run earlier.val)
        (stageObserve (fun sample => faultOf (worlds sample))
          full run earlier.val)
        (indexedLazyPoints frames draws worlds full run earlier.val) =
          some bit)
    (empty : scan
      (stageTarget (fun sample => faultOf (worlds sample))
        (fun index => full.take index) run stage.val)
      (stageObserve (fun sample => faultOf (worlds sample))
        full run stage.val)
      (indexedLazyPoints frames draws worlds full run stage.val) = none) :
    indexedReachedHistory frames draws worlds full run stage attempts
      (indexedTrace frames draws worlds run stage) := by
  have currentCount :
      (scanWithCounts
        (stageTarget (fun sample => faultOf (worlds sample))
          (fun index => full.take index) run stage.val)
        (stageObserve (fun sample => faultOf (worlds sample))
          full run stage.val)
        (indexedLazyPoints frames draws worlds full run stage.val)).2.1 =
        attempts := by
    rw [empty_scan_counts_entire_tape _ _ _ empty]
    have completed := indexed_lazy_completed_or_exhausted
      frames draws worlds full run stage
    rcases completed with hit | exhausted
    · rw [empty] at hit
      cases hit
    · exact exhausted
  have traceLength :
      (indexedTrace frames draws worlds run stage).length =
        attempts := by
    exact host_trace_length (frames stage)
      (sampledKeys draws run stage) (worlds run) attempts []
  constructor
  · constructor
    · intro earlier before
      obtain ⟨bit, hit⟩ := prior earlier before
      exact ⟨bit, (scan_with_counts_result _ _ _).trans hit⟩
    · exact le_of_eq currentCount.symm
  · rw [← traceLength]
    exact List.take_length

end Cryptopals.Fault66FirstMissingReached
