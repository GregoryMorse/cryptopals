import Fault66GlobalFrameTraceInvariance
import Fault66ConstructedTraceNext

set_option autoImplicit false
set_option Elab.async false

/-! A source choice index records its scalar key, independently of the
global-prior field. This is the first deterministic step in reconstructing
the actual prior frame from a bounded observed transcript. -/
namespace Cryptopals.Fault66HostChoiceKeyRecovery

open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IndexedSourceHazard
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66GlobalFrameTraceInvariance
open Cryptopals.Fault66ConstructedTraceNext

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

noncomputable def decodedKey (frame : SourceFrame) (index : Nat) :
    Fin (order - 1) := by
  classical
  exact if inRange : index < sourceChoices frame then
    ((Fintype.equivFin
      (FullChoice frame.known (fullBits frame) frame.targeted)).symm
        ⟨index, inRange⟩).1
  else ⟨0, by decide⟩

theorem decoded_key_host_index (frame : SourceFrame)
    (key : Fin (order - 1)) (world : World) :
    decodedKey frame (hostIndex frame key world).val = key := by
  classical
  simp only [decodedKey, dite_eq_left (hostIndex frame key world).isLt]
  change (((Fintype.equivFin
    (FullChoice frame.known (fullBits frame) frame.targeted)).symm
      (hostIndex frame key world)).1) = key
  simp [hostIndex]

theorem decoded_key_global_frame_index
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat)
    (key : Fin (order - 1)) (world : World) :
    decodedKey (templates stage history)
      (hostIndex
        (globalFrames templates keys completed completedBound
          stage history) key world).val = key := by
  rw [host_index_global_frames_val_eq templates keys completed
    completedBound stage history key world]
  exact decoded_key_host_index (templates stage history) key world

theorem decoded_key_at_reached_choice
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (world : World) (remaining : Nat)
    (start past : List Nat) (next : Nat)
    (short : past.length < remaining)
    (reached : ∃ suffix,
      hostTrace frames keys world remaining start =
        past ++ next :: suffix) :
    decodedKey (frames (start ++ past)) next =
      keys (start ++ past) := by
  obtain ⟨suffix, reachedEq⟩ := reached
  obtain ⟨later, nextEq⟩ := host_trace_next_after_prefix
    frames keys world remaining start past short
    ⟨next :: suffix, reachedEq⟩
  have sameTail := reachedEq.symm.trans nextEq
  have sameHead := congrArg
    (fun path : List Nat => (path.drop past.length).head?) sameTail
  have nextVal : next = (hostIndex (frames (start ++ past))
      (keys (start ++ past)) world).val := by
    simpa using sameHead
  rw [nextVal]
  exact decoded_key_host_index (frames (start ++ past))
    (keys (start ++ past)) world

end Cryptopals.Fault66HostChoiceKeyRecovery
