import Fault66TerminalEventTransport
import FiniteSequentialStopOnValue

set_option autoImplicit false
set_option Elab.async false

/-! The Challenge 66 parser's first exhausted sampler table is included in
    its visited transcript, after which no further table is read. Every
    predicate of that stopped transcript has exactly the same finite source
    proportion in request order and at the controller's distinct slots. -/
namespace Cryptopals.Fault66CausalStopEventTransport

open Cryptopals.Fault66CausalTranscriptMass
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.FiniteSequentialAdaptiveLaw
open Cryptopals.FiniteAdaptiveTranscriptEvent
open Cryptopals.FiniteSequentialStopOnValue
open Cryptopals.Fault66TerminalEventTransport

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

def exhausted (table : RawTable) : Bool := (chosenRaw table).isNone

noncomputable def stopAtExhaustion (world : World) (full : List Bool)
    (history : List RawTable) : Option (Fin requests) :=
  stopNext (finiteNext world full) exhausted history

theorem sequential_stopped_is_terminal_prefix
    (world : World) (full : List Bool)
    (source : List.Vector RawTable requests) :
    observedFromSequence (stopAtExhaustion world full) [] requests source.val =
      throughFirst exhausted
        (observedFromSequence (finiteNext world full) [] requests
          source.val) := by
  exact initial_observed_stop_eq_prefix (finiteNext world full)
    exhausted source.val requests

theorem indexed_stopped_is_terminal_prefix
    (world : World) (full : List Bool)
    (source : Fin requests → RawTable) :
    observedFromOracle (stopAtExhaustion world full) source [] requests =
      throughFirst exhausted
        (observedFromOracle (finiteNext world full) source [] requests) := by
  exact initial_oracle_stop_eq_prefix (finiteNext world full)
    exhausted source requests

theorem stopped_bad_event_fraction_eq
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable)
    (bad : List RawTable → Prop) [DecidablePred bad] :
    (Fintype.card {source : List.Vector RawTable requests //
      bad (observedFromSequence (stopAtExhaustion world full) []
        requests source.val)} : ℚ) /
        Fintype.card (List.Vector RawTable requests) =
      (Fintype.card {source : Fin requests → RawTable //
        bad (observedFromOracle (stopAtExhaustion world full) source []
          requests)} : ℚ) /
        Fintype.card (Fin requests → RawTable) := by
  classical
  have transported := concrete_terminal_bad_event_fraction_eq world full
    fallback (fun values => bad (throughFirst exhausted values))
  simpa only [sequential_stopped_is_terminal_prefix,
    indexed_stopped_is_terminal_prefix] using transported

end Cryptopals.Fault66CausalStopEventTransport
