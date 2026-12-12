import Fault66CausalRawRun

set_option autoImplicit false
set_option Elab.async false

/-! A causal raw run stopped by its controller has no next requested slot. -/
namespace Cryptopals.Fault66RawControllerTerminal

open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66NativeRawStreamWindow
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamWindows

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw

theorem controller_stop_next_none (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw)
    (stopped : (run world full fuel history stream).reason =
      StopReason.controller) :
    nextTableSlot world full
      (history ++ (run world full fuel history stream).tables) = none := by
  induction fuel generalizing history stream with
  | zero =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen]
      | some slot => simp [run, chosen] at stopped
  | succ previous ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen]
      | some slot =>
          by_cases enough : 256 ≤ stream.length
          · let table := rawWindow stream enough
            let draw := consume good 256 stream
            cases accepted : draw.1 with
            | none => simp [run, chosen, enough, draw, accepted] at stopped
            | some output =>
                have tailStop :
                    (run world full previous (history ++ [table])
                      draw.2.1).reason = StopReason.controller := by
                  simpa [run, chosen, enough, draw, accepted] using stopped
                have tail := ih (history ++ [table]) draw.2.1 tailStop
                simpa [run, chosen, enough, draw, accepted,
                  List.append_assoc] using tail
          · simp [run, chosen, enough] at stopped

end Cryptopals.Fault66RawControllerTerminal
