import Fault66GlobalFrameTraceInvariance
import Fault66IndexedOutputPrefixCausality

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! For supplied completed earlier histories, the current indexed prefix
depends only on the earlier raw tables and previously queried outputs even
when each source world regenerates its own global-prior frames. The remaining
F21-A1 task is to derive those completed histories and their revealed-output
set from the actual reached source, rather than supplying them. -/
namespace Cryptopals.Fault66RegeneratedOutputPrefixCausality

open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedOutputPrefixCausality
open Cryptopals.Fault66GlobalFrameTraceInvariance

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable

theorem indexed_current_prefix_iff_of_regenerated_frames
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (samePrior : priorRawView stage history.length firstRaw =
      priorRawView stage history.length secondRaw)
    (firstWorld secondWorld : World)
    (agree : ∀ input ∈ priorQuerySet templates stage history.length
      completed history (priorRawView stage history.length firstRaw),
      firstWorld input = secondWorld input) :
    let firstKeys := sourceKeys firstRaw
    let secondKeys := sourceKeys secondRaw
    let firstFrames := globalFrames templates firstKeys completed completedBound
    let secondFrames := globalFrames templates secondKeys completed completedBound
    (hostTrace (firstFrames stage) (firstKeys stage) firstWorld attempts []).take
        history.length = history ↔
      (hostTrace (secondFrames stage) (secondKeys stage) secondWorld attempts []).take
        history.length = history := by
  intro firstKeys secondKeys firstFrames secondFrames
  have original := indexed_current_prefix_iff_of_prior_raw_and_outputs
    templates firstRaw secondRaw completed completedBound stage history
    bounded samePrior firstWorld secondWorld agree
  have replacement :
      hostTrace (firstFrames stage) (secondKeys stage) secondWorld
        attempts [] =
      hostTrace (secondFrames stage) (secondKeys stage) secondWorld
        attempts [] := by
    calc
      _ = hostTrace (templates stage) (secondKeys stage) secondWorld
          attempts [] :=
        host_trace_global_frames_eq templates firstKeys secondKeys
          completed completedBound stage secondWorld attempts []
      _ = _ :=
        (host_trace_global_frames_eq templates secondKeys secondKeys
          completed completedBound stage secondWorld attempts []).symm
  exact original.trans (by rw [replacement])

end Cryptopals.Fault66RegeneratedOutputPrefixCausality
