import FiniteVisitObservation
import Fault66IndexedNativeVisitSchedule

set_option autoImplicit false
set_option Elab.async false

/-! The indexed Challenge 66 model uses a raw table only through its selected
scalar. Keeping that scalar at every slot keeps the constructed traces,
candidate points and complete chronological visit schedule unchanged. -/
namespace Cryptopals.Fault66IndexedKeyStability

open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66IndexedNativeVisitSchedule
open Cryptopals.FiniteVisitAssignment
open Cryptopals.FiniteVisitObservation

private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample

theorem sampled_keys_eq_of_slot_keys_eq {Ω : Type*}
    (first second : Fin requests → Ω → RawTable)
    (sample : Ω)
    (same : ∀ slot : Fin requests,
      sampledKey (first slot sample) = sampledKey (second slot sample))
    (stage : Fin 123) (history : List Nat) :
    sampledKeys first sample stage history =
      sampledKeys second sample stage history := by
  by_cases bounded : history.length <
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
  · simpa only [sampledKeys, bounded, dite_true] using
      same (slot stage ⟨history.length, bounded⟩)
  · simp [sampledKeys, bounded]

theorem indexed_trace_eq_of_slot_keys_eq {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (sample : Ω)
    (same : ∀ slot : Fin requests,
      sampledKey (first slot sample) = sampledKey (second slot sample))
    (stage : Fin 123) :
    indexedTrace frames first worlds sample stage =
      indexedTrace frames second worlds sample stage := by
  have keysEq : sampledKeys first sample stage =
      sampledKeys second sample stage := by
    funext history
    exact sampled_keys_eq_of_slot_keys_eq first second sample
      same stage history
  unfold indexedTrace
  rw [keysEq]

theorem indexed_points_eq_of_slot_keys_eq {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (sample : Ω)
    (same : ∀ slot : Fin requests,
      sampledKey (first slot sample) = sampledKey (second slot sample))
    (stage : Nat) :
    indexedPoints frames first worlds sample stage =
      indexedPoints frames second worlds sample stage := by
  by_cases bounded : stage < 123
  · have keysEq : sampledKeys first sample ⟨stage, bounded⟩ =
        sampledKeys second sample ⟨stage, bounded⟩ := by
      funext history
      exact sampled_keys_eq_of_slot_keys_eq first second sample
        same ⟨stage, bounded⟩ history
    have pointsEq : indexedPointOf first sample ⟨stage, bounded⟩ =
        indexedPointOf second sample ⟨stage, bounded⟩ := by
      unfold indexedPointOf
      rw [keysEq]
    simp only [indexedPoints, bounded, dite_true]
    rw [pointsEq,
      indexed_trace_eq_of_slot_keys_eq frames first second worlds
        sample same ⟨stage, bounded⟩]
  · simp [indexedPoints, bounded]

theorem indexed_lazy_points_eq_of_slot_keys_eq {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (sample : Ω)
    (same : ∀ slot : Fin requests,
      sampledKey (first slot sample) = sampledKey (second slot sample))
    (stage : Nat) :
    indexedLazyPoints frames first worlds fullBits sample stage =
      indexedLazyPoints frames second worlds fullBits sample stage := by
  unfold indexedLazyPoints
  unfold Cryptopals.Fault66FirstSuccessHost.consumedPoints
  rw [indexed_points_eq_of_slot_keys_eq frames first second
    worlds sample same stage]

theorem indexed_visits_eq_of_slot_keys_eq {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (sample : Ω)
    (same : ∀ slot : Fin requests,
      sampledKey (first slot sample) = sampledKey (second slot sample)) :
    indexedNativeVisits frames first worlds fullBits sample =
      indexedNativeVisits frames second worlds fullBits sample := by
  have pointsEq :
      indexedLazyPoints frames first worlds fullBits sample =
        indexedLazyPoints frames second worlds fullBits sample := by
    funext stage
    exact indexed_lazy_points_eq_of_slot_keys_eq frames first
      second worlds fullBits sample same stage
  unfold indexedNativeVisits
  rw [pointsEq]

end Cryptopals.Fault66IndexedKeyStability
