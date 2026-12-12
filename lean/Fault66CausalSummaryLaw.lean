import Fault66CausalOrderedFill

set_option autoImplicit false
set_option Elab.async false

/-! Every event of the entire causal raw-parser summary has the same exact
    finite law under request-ordered uniform full tables and the controller's
    distinct indexed uniform tables. The summary records visited candidate
    points, accepted raw outputs, charged words and the stop reason. -/
namespace Cryptopals.Fault66CausalSummaryLaw

open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66CausalStopEventTransport
open Cryptopals.FiniteSequentialAdaptiveLaw
open Cryptopals.FiniteAdaptiveTranscriptEvent

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem causal_summary_bad_event_fraction_eq
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable)
    (bad : CausalSummary → Prop) [DecidablePred bad] :
    (Fintype.card {source : List.Vector RawTable requests //
      bad (transcriptSummary world full
        (observedFromSequence (stopAtExhaustion world full) []
          requests source.val))} : ℚ) /
        Fintype.card (List.Vector RawTable requests) =
      (Fintype.card {source : Fin requests → RawTable //
        bad (transcriptSummary world full
          (observedFromOracle (stopAtExhaustion world full) source []
            requests))} : ℚ) /
        Fintype.card (Fin requests → RawTable) := by
  classical
  exact stopped_bad_event_fraction_eq world full fallback
    (fun tables => bad (transcriptSummary world full tables))

end Cryptopals.Fault66CausalSummaryLaw
