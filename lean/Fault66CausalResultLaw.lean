import Fault66FullRawSourceEquiv
import Fault66PointStreamResult

set_option autoImplicit false
set_option Elab.async false

/-! Transport every finite event of the terminal scalar and two work counters
    computed from a stopped causal point transcript. The source law here is
    exact; identifying the transcript with both literal hosts is separate. -/
namespace Cryptopals.Fault66CausalResultLaw

open Cryptopals.Fault66FullRawSourceEquiv
open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66CausalStopEventTransport
open Cryptopals.Fault66PointStreamResult
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.FiniteAdaptiveTranscriptEvent

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

noncomputable def replayedResult (world : World) (full : List Bool)
    (base publicPoint : Point) (summary : CausalSummary) :
    Option Nat × Nat × Nat :=
  streamScalarResult (actualTarget world full) (actualObserve world full)
    base publicPoint summary.points

noncomputable def stoppedHostResult (world : World) (full : List Bool)
    (base publicPoint : Point) (summary : CausalSummary) : Option Nat :=
  if summary.reason = Cryptopals.Fault66CausalRawRun.StopReason.sampler
  then none
  else (replayedResult world full base publicPoint summary).1

theorem raw_only_replayed_result_bad_event_fraction_eq_indexed
    (world : World) (full : List Bool) (base publicPoint : Point)
    (fallback : Nat → RawTable)
    (bad : Option Nat × Nat × Nat → Prop) [DecidablePred bad] :
    (Fintype.card {rawTape :
        Cryptopals.FirstAcceptedSpliceSequence.Tape Raw (256 * requests) //
      bad (replayedResult world full base publicPoint
        (rawSummary (Cryptopals.Fault66CausalRawRun.run world full
          requests [] rawTape.val)))} : ℚ) /
        Fintype.card
          (Cryptopals.FirstAcceptedSpliceSequence.Tape Raw
            (256 * requests)) =
      (Fintype.card {source : Fin requests → RawTable //
        bad (replayedResult world full base publicPoint
          (transcriptSummary world full
            (observedFromOracle (stopAtExhaustion world full) source []
              requests)))} : ℚ) /
        Fintype.card (Fin requests → RawTable) := by
  classical
  exact raw_only_summary_bad_event_fraction_eq_indexed
    world full fallback
    (fun summary => bad (replayedResult world full base publicPoint summary))

theorem raw_only_stopped_host_bad_event_fraction_eq_indexed
    (world : World) (full : List Bool) (base publicPoint : Point)
    (fallback : Nat → RawTable)
    (bad : Option Nat → Prop) [DecidablePred bad] :
    (Fintype.card {rawTape :
        Cryptopals.FirstAcceptedSpliceSequence.Tape Raw (256 * requests) //
      bad (stoppedHostResult world full base publicPoint
        (rawSummary (Cryptopals.Fault66CausalRawRun.run world full
          requests [] rawTape.val)))} : ℚ) /
        Fintype.card
          (Cryptopals.FirstAcceptedSpliceSequence.Tape Raw
            (256 * requests)) =
      (Fintype.card {source : Fin requests → RawTable //
        bad (stoppedHostResult world full base publicPoint
          (transcriptSummary world full
            (observedFromOracle (stopAtExhaustion world full) source []
              requests)))} : ℚ) /
        Fintype.card (Fin requests → RawTable) := by
  classical
  exact raw_only_summary_bad_event_fraction_eq_indexed
    world full fallback
    (fun summary => bad (stoppedHostResult world full base publicPoint summary))

end Cryptopals.Fault66CausalResultLaw
