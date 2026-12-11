import Fault66GlobalPriorFrames
import Fault66IndexedHostPremises

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The installed global-prior field is used by the probability accounting,
not by the deterministic choice index. Consequently, supplying any bounded
completed histories to `globalFrames` leaves the entire indexed trace and
the points generated from it unchanged. This removes the fixed-frame
restriction from the deterministic current-prefix output theorem; identifying
the actual completed histories and their revealed-output fiber remains open. -/
namespace Cryptopals.Fault66GlobalFrameTraceInvariance

open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedSourceHazard

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

theorem host_index_val_eq_of_fields
    (first second : SourceFrame)
    (key : Fin (order - 1)) (world : World)
    (known : first.known = second.known)
    (bits : fullBits first = fullBits second)
    (targeted : first.targeted = second.targeted) :
    (hostIndex first key world).val =
      (hostIndex second key world).val := by
  let encode : List Bool → List Bool → Bool → Nat :=
    fun pref full target =>
      ((Fintype.equivFin (FullChoice pref full target))
        ⟨key, fun input => world input.val⟩).val
  change encode first.known (fullBits first) first.targeted =
    encode second.known (fullBits second) second.targeted
  rw [known, bits, targeted]

theorem host_index_global_frames_val_eq
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat)
    (key : Fin (order - 1)) (world : World) :
    (hostIndex (globalFrames templates keys completed completedBound
      stage history) key world).val =
        (hostIndex (templates stage history) key world).val := by
  apply host_index_val_eq_of_fields
  · exact global_frames_known_eq templates keys completed
      completedBound stage history
  · exact global_frames_full_bits_eq templates keys completed
      completedBound stage history
  · by_cases bounded : history.length ≤ attempts
    · simp [globalFrames, bounded, withGlobalPrior]
    · simp [globalFrames, bounded]

theorem host_trace_global_frames_eq
    (templates : Fin 123 → List Nat → SourceFrame)
    (frameKeys traceKeys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (world : World)
    (remaining : Nat) (history : List Nat) :
    hostTrace
      (globalFrames templates frameKeys completed completedBound stage)
      (traceKeys stage) world remaining history =
    hostTrace (templates stage) (traceKeys stage) world remaining history := by
  induction remaining generalizing history with
  | zero => rfl
  | succ previous ih =>
      simp only [hostTrace]
      rw [host_index_global_frames_val_eq templates frameKeys completed
        completedBound stage history (traceKeys stage history) world]
      exact congrArg (List.cons _)
        (ih (history ++ [
          (hostIndex (templates stage history)
            (traceKeys stage history) world).val]))

theorem indexed_trace_global_frames_eq
    {Ω : Type*}
    (templates : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) :
    indexedTrace
      (globalFrames templates (sampledKeys draws run)
        completed completedBound)
      draws worlds run stage =
    indexedTrace templates draws worlds run stage := by
  exact host_trace_global_frames_eq templates (sampledKeys draws run)
    (sampledKeys draws run)
    completed completedBound stage (worlds run) attempts []

end Cryptopals.Fault66GlobalFrameTraceInvariance
