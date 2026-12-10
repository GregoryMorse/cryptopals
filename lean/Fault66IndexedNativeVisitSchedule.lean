import Fault66NativeVisitSchedule
import Fault66IndexedLazyPoints

set_option autoImplicit false
set_option Elab.async false

/-! Instantiate the source-shaped chronological visit schedule with the
indexed on-demand 125-bit candidate and observation functions. The result
identifies every reached modeled draw as one reserved stage/trial slot. -/
namespace Cryptopals.Fault66IndexedNativeVisitSchedule

open Cryptopals.FaultOracle
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66FirstSuccessHost
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66NativeVisitSchedule
open Cryptopals.Fault66FullLoopCounts

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

noncomputable def indexedNativeVisits {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool) (run : Ω) :
    List Nat :=
  nativeVisits (indexedLazyPoints frames draws worlds fullBits run)
    (stageTarget (fun sample => faultOf (worlds sample))
      (fun index => fullBits.take index) run)
    (stageObserve (fun sample => faultOf (worlds sample))
      fullBits run) 123 0

theorem indexed_lazy_point_cap_all {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool) (run : Ω)
    (stage : Nat) :
    (indexedLazyPoints frames draws worlds fullBits run stage).length ≤
      attempts := by
  by_cases inRange : stage < 123
  · exact indexed_lazy_stage_bound frames draws worlds fullBits
      run ⟨stage, inRange⟩
  · simp [indexedLazyPoints, consumedPoints, indexedPoints,
      inRange, firstSuccessSplit]

theorem indexed_native_visits_count {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool) (run : Ω) :
    (indexedNativeVisits frames draws worlds fullBits run).length ≤
      123 * attempts := by
  unfold indexedNativeVisits
  rw [native_visits_length_eq_counted]
  exact (recover_stages_with_counts_bounds
    (indexedLazyPoints frames draws worlds fullBits run)
    (stageTarget (fun sample => faultOf (worlds sample))
      (fun index => fullBits.take index) run)
    (stageObserve (fun sample => faultOf (worlds sample))
      fullBits run) attempts
    (indexed_lazy_point_cap_all frames draws worlds fullBits run)
    123 0).2

theorem indexed_native_visits_equal_candidate_counter {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool) (run : Ω)
    (base publicPoint : Point) :
    (indexedNativeVisits frames draws worlds fullBits run).length =
      (Cryptopals.Fault66NativeLoopSchedule.nativeScalarResult
        (indexedLazyPoints frames draws worlds fullBits run)
        (stageTarget (fun sample => faultOf (worlds sample))
          (fun index => fullBits.take index) run)
        (stageObserve (fun sample => faultOf (worlds sample))
          fullBits run) base publicPoint).2.1 := by
  unfold indexedNativeVisits
  simpa only [Cryptopals.Fault66NativeLoopSchedule.nativeScalarResult] using
    native_visits_length_eq_loop
      (indexedLazyPoints frames draws worlds fullBits run)
      (stageTarget (fun sample => faultOf (worlds sample))
        (fun index => fullBits.take index) run)
      (stageObserve (fun sample => faultOf (worlds sample))
        fullBits run) 123 0 []

theorem indexed_native_visit_is_reserved_slot {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool) (run : Ω)
    (index : Nat)
    (visited : index ∈ indexedNativeVisits frames draws worlds
      fullBits run) :
    ∃ stage : Fin 123, ∃ trial : Fin attempts,
      index = (Cryptopals.Fault66DirectSampledTrace.slot stage trial).val := by
  unfold indexedNativeVisits at visited
  exact native_visit_is_indexed_slot
    (indexedLazyPoints frames draws worlds fullBits run)
    (stageTarget (fun sample => faultOf (worlds sample))
      (fun trial => fullBits.take trial) run)
    (stageObserve (fun sample => faultOf (worlds sample))
      fullBits run)
    (indexed_lazy_point_cap_all frames draws worlds fullBits run)
    123 0 (by omega) index visited

end Cryptopals.Fault66IndexedNativeVisitSchedule
