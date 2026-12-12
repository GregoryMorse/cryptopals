import Fault66FirstMissingReached
import Fault66ActualGoodPairChild
import Fault66FixedBitsSourceTotal

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Specialize first-failure reachability to the actual, source-dependent
global-prior frames rather than a fixed template frame family. -/
namespace Cryptopals.Fault66FirstMissingActual

open Cryptopals.FaultOracle
open Cryptopals.Fault66FirstMissingReached
open Cryptopals.Fault66FirstMissingStage
open Cryptopals.Fault66NativeReachedPrefix
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualGoodPairChild
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FixedBitsSourceTotal
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66BoundedStageControl

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

noncomputable def actualLazyPoints
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) :
    Nat → List Point :=
  indexedLazyPoints (actualFrames templates full raw world)
    (fun slot (_ : Unit) => raw slot) (fun _ => world) full ()

noncomputable def actualTrace
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (stage : Fin 123) : List Nat :=
  indexedTrace (actualFrames templates full raw world)
    (fun slot (_ : Unit) => raw slot) (fun _ => world) () stage

def actualTarget (world : World) (full : List Bool) :
    Nat → Point → Option Bool :=
  stageTarget (fun (_ : Unit) => faultOf world)
    (fun index => full.take index) ()

def actualObserve (world : World) (full : List Bool) :
    Nat → Point → Bool :=
  stageObserve (fun (_ : Unit) => faultOf world) full ()

theorem first_empty_reaches_actual_full_trace
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (stage : Fin 123)
    (prior : ∀ earlier : Fin 123, earlier.val < stage.val →
      ∃ bit, scan (actualTarget world full earlier.val)
        (actualObserve world full earlier.val)
        (actualLazyPoints templates full raw world earlier.val) = some bit)
    (empty : scan (actualTarget world full stage.val)
      (actualObserve world full stage.val)
      (actualLazyPoints templates full raw world stage.val) = none) :
    actualReachedEvent templates full stage
      (actualTrace templates full raw world stage) raw world := by
  have reached := indexed_first_empty_reaches_full_trace
    (actualFrames templates full raw world)
    (fun slot (_ : Unit) => raw slot) (fun _ => world) full () stage
    (by
      intro earlier before
      exact prior earlier before)
    empty
  have traceLength :
      (actualTrace templates full raw world stage).length = attempts := by
    exact host_trace_length
      ((actualFrames templates full raw world) stage)
      (sampledKeys (fun slot (_ : Unit) => raw slot) () stage)
      world attempts []
  change indexedReachedHistory
    (actualFrames templates full raw world)
    (fun slot (_ : Unit) => raw slot) (fun _ => world) full () stage
    (actualTrace templates full raw world stage).length
    (actualTrace templates full raw world stage)
  rw [traceLength]
  exact reached

theorem bad_actual_scanner_has_reached_first_empty_stage
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (length : full.length = 124)
    (raw : RawSource) (world : World)
    (base publicPoint : Point) (secret : Nat)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits (bitAt full) 123 0) +
        (if bitAt full 123 then 1 else 0))
    (bad : recoverScalar
      (actualLazyPoints templates full raw world)
      (actualTarget world full) (actualObserve world full)
      base publicPoint ≠ some secret) :
    ∃ stage : Fin 123,
      actualReachedEvent templates full stage
        (actualTrace templates full raw world stage) raw world ∧
      scan (actualTarget world full stage.val)
        (actualObserve world full stage.val)
        (actualLazyPoints templates full raw world stage.val) = none := by
  have valid : ∀ stage point aimed,
      actualTarget world full stage point = some aimed →
      actualObserve world full stage point = true →
      bitAt full stage = !aimed :=
    fixed_bits_observation_is_sound
      (fun (_ : Unit) => faultOf world) full length ()
  obtain ⟨index, inRange, prior, empty⟩ :=
    wrong_or_missing_requires_first_empty_stage
      (actualLazyPoints templates full raw world)
      (actualTarget world full) (actualObserve world full)
      (bitAt full) base publicPoint secret (bitAt full 123)
      valid nonzero given encoded bad
  let stage : Fin 123 := ⟨index, inRange⟩
  have reached := first_empty_reaches_actual_full_trace
    templates full raw world stage
    (by
      intro earlier before
      exact prior earlier.val before)
    empty
  exact ⟨stage, reached, empty⟩

end Cryptopals.Fault66FirstMissingActual
