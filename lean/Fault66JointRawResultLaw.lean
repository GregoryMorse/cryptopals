import FiniteConditionalEventFraction
import Fault66CausalResultLaw

set_option autoImplicit false
set_option Elab.async false

/-! Lift the exact raw-tape/indexed-table replayed-result event law from
    each fixed ideal world to the same finite ideal-world distribution on
    both source spaces. The physical OS/SHA law remains a separate premise. -/
namespace Cryptopals.Fault66JointRawResultLaw

open Cryptopals.FiniteConditionalEventFraction
open Cryptopals.Fault66CausalResultLaw
open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66CausalStopEventTransport
open Cryptopals.FiniteAdaptiveTranscriptEvent

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTape :=
  Cryptopals.FirstAcceptedSpliceSequence.Tape Raw (256 * requests)
private abbrev Indexed := Fin requests → RawTable

theorem joint_raw_replayed_result_bad_event_fraction_eq_indexed
    [Fintype World] [Nonempty World]
    (full : List Bool) (base publicPoint : Point)
    (fallback : Nat → RawTable)
    (bad : Option Nat × Nat × Nat → Prop) [DecidablePred bad] :
    (Fintype.card {source : RawTape × World //
      bad (replayedResult source.2 full base publicPoint
        (rawSummary (Cryptopals.Fault66CausalRawRun.run source.2
          full requests [] source.1.val)))} : ℚ) /
        Fintype.card (RawTape × World) =
      (Fintype.card {source : Indexed × World //
        bad (replayedResult source.2 full base publicPoint
          (transcriptSummary source.2 full
            (observedFromOracle (stopAtExhaustion source.2 full)
              source.1 [] requests)))} : ℚ) /
        Fintype.card (Indexed × World) := by
  classical
  exact product_fraction_eq (A := RawTape) (B := Indexed) (W := World)
    (fun raw world =>
      bad (replayedResult world full base publicPoint
        (rawSummary (Cryptopals.Fault66CausalRawRun.run world full
          requests [] raw.val))))
    (fun indexed world =>
      bad (replayedResult world full base publicPoint
        (transcriptSummary world full
          (observedFromOracle (stopAtExhaustion world full) indexed []
            requests))))
    (fun world => raw_only_replayed_result_bad_event_fraction_eq_indexed
      world full base publicPoint fallback bad)

theorem joint_raw_stopped_host_bad_event_fraction_eq_indexed
    [Fintype World] [Nonempty World]
    (full : List Bool) (base publicPoint : Point)
    (fallback : Nat → RawTable)
    (bad : Option Nat → Prop) [DecidablePred bad] :
    (Fintype.card {source : RawTape × World //
      bad (stoppedHostResult source.2 full base publicPoint
        (rawSummary (Cryptopals.Fault66CausalRawRun.run source.2
          full requests [] source.1.val)))} : ℚ) /
        Fintype.card (RawTape × World) =
      (Fintype.card {source : Indexed × World //
        bad (stoppedHostResult source.2 full base publicPoint
          (transcriptSummary source.2 full
            (observedFromOracle (stopAtExhaustion source.2 full)
              source.1 [] requests)))} : ℚ) /
        Fintype.card (Indexed × World) := by
  classical
  exact product_fraction_eq (A := RawTape) (B := Indexed) (W := World)
    (fun raw world =>
      bad (stoppedHostResult world full base publicPoint
        (rawSummary (Cryptopals.Fault66CausalRawRun.run world full
          requests [] raw.val))))
    (fun indexed world =>
      bad (stoppedHostResult world full base publicPoint
        (transcriptSummary world full
          (observedFromOracle (stopAtExhaustion world full) indexed []
            requests))))
    (fun world => raw_only_stopped_host_bad_event_fraction_eq_indexed
      world full base publicPoint fallback bad)

end Cryptopals.Fault66JointRawResultLaw
