import Fault66SequentialTranscriptLaw
import FiniteFiberEventAggregation

set_option autoImplicit false
set_option Elab.async false

/-! Every predicate of the concrete controller's terminal table transcript
    has the same exact finite source proportion under request-ordered uniform
    tables and the indexed oracle. This includes unions of bad-result paths;
    identifying either literal host's result as such a predicate is separate. -/
namespace Cryptopals.Fault66TerminalEventTransport

open Cryptopals.Fault66SequentialTranscriptLaw
open Cryptopals.Fault66CausalTranscriptMass
open Cryptopals.FiniteAdaptiveTranscriptEvent
open Cryptopals.FiniteSequentialAdaptiveLaw
open Cryptopals.FiniteFiberEventAggregation

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem concrete_terminal_bad_event_cross_count
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable)
    (bad : List RawTable → Prop) [DecidablePred bad] :
    Fintype.card (Fin requests → RawTable) *
        Fintype.card {source : List.Vector RawTable requests //
          bad (observedFromSequence (finiteNext world full) [] requests
            source.1)} =
      Fintype.card (List.Vector RawTable requests) *
        Fintype.card {source : Fin requests → RawTable //
          bad (observedFromOracle (finiteNext world full) source []
            requests)} := by
  classical
  exact cross_count_bad_event
    (fun source : List.Vector RawTable requests =>
      observedFromSequence (finiteNext world full) [] requests source.1)
    (fun source : Fin requests → RawTable =>
      observedFromOracle (finiteNext world full) source [] requests)
    bad (concrete_terminal_cross_count_all_values world full fallback)

theorem concrete_terminal_bad_event_fraction_eq
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable)
    (bad : List RawTable → Prop) [DecidablePred bad] :
    (Fintype.card {source : List.Vector RawTable requests //
      bad (observedFromSequence (finiteNext world full) [] requests
        source.1)} : ℚ) /
        Fintype.card (List.Vector RawTable requests) =
      (Fintype.card {source : Fin requests → RawTable //
        bad (observedFromOracle (finiteNext world full) source []
          requests)} : ℚ) /
        Fintype.card (Fin requests → RawTable) := by
  classical
  exact bad_event_fraction_eq
    (fun source : List.Vector RawTable requests =>
      observedFromSequence (finiteNext world full) [] requests source.1)
    (fun source : Fin requests → RawTable =>
      observedFromOracle (finiteNext world full) source [] requests)
    bad (concrete_terminal_cross_count_all_values world full fallback)

end Cryptopals.Fault66TerminalEventTransport
