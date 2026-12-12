import Fault66CausalRawRun
import Fault66FreshFillerWindow

set_option autoImplicit false
set_option Elab.async false

/-! Run the same causal host schedule with the unread portion of each visited
    table filled independently. The whole observable transcript and source
    cost are invariant because the controller depends only on the accepted
    scalar, never on the unread lookahead. -/
namespace Cryptopals.Fault66FreshFilledRun

open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66NativeRawStreamWindow
open Cryptopals.Fault66FreshFillerWindow
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.FirstAcceptedStreamCoupling

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw

noncomputable def runFresh (world : World) (full : List Bool)
    (filler : Nat → RawTable) :
    Nat → List RawTable → List Raw → Report
  | 0, history, stream =>
      { tables := [], outputs := [], remaining := stream, rawWords := 0,
        reason := if (nextTableSlot world full history).isNone then
          .controller else .fuel }
  | fuel + 1, history, stream =>
      match nextTableSlot world full history with
      | none =>
          { tables := [], outputs := [], remaining := stream,
            rawWords := 0, reason := .controller }
      | some slot =>
          if enough : 256 ≤ stream.length then
            let table := freshFilledTable stream enough (filler slot)
            let draw := consume good 256 stream
            match draw.1 with
            | none =>
                { tables := [table], outputs := [],
                  remaining := draw.2.1, rawWords := draw.2.2,
                  reason := .sampler }
            | some output =>
                let later := runFresh world full filler fuel
                  (history ++ [table]) draw.2.1
                { tables := table :: later.tables,
                  outputs := output :: later.outputs,
                  remaining := later.remaining,
                  rawWords := draw.2.2 + later.rawWords,
                  reason := later.reason }
          else
            { tables := [], outputs := [], remaining := stream,
              rawWords := 0, reason := .shortStream }

def SameObservable (left right : Report) : Prop :=
  left.outputs = right.outputs ∧
    left.remaining = right.remaining ∧
    left.rawWords = right.rawWords ∧
    left.reason = right.reason ∧
    left.tables.map sampledPoint = right.tables.map sampledPoint

theorem next_table_slot_of_same_points
    (world : World) (full : List Bool)
    (left right : List RawTable)
    (same : left.map sampledPoint = right.map sampledPoint) :
    nextTableSlot world full left = nextTableSlot world full right := by
  simp only [nextTableSlot, same]

theorem fresh_run_observables_eq_raw_run
    (world : World) (full : List Bool) (filler : Nat → RawTable)
    (fuel : Nat) (left right : List RawTable) (stream : List Raw)
    (same : left.map sampledPoint = right.map sampledPoint) :
    SameObservable (run world full fuel left stream)
      (runFresh world full filler fuel right stream) := by
  induction fuel generalizing left right stream with
  | zero =>
      have chosen := next_table_slot_of_same_points world full left right same
      simp [SameObservable, run, runFresh, chosen]
  | succ previous ih =>
      have nextEq := next_table_slot_of_same_points world full left right same
      cases chosen : nextTableSlot world full left with
      | none =>
          have rightChosen : nextTableSlot world full right = none :=
            nextEq.symm.trans chosen
          simp [SameObservable, run, runFresh, chosen, rightChosen]
      | some slot =>
          have rightChosen : nextTableSlot world full right = some slot :=
            nextEq.symm.trans chosen
          by_cases enough : 256 ≤ stream.length
          · let rawTable := rawWindow stream enough
            let filledTable := freshFilledTable stream enough (filler slot)
            have samePoint : sampledPoint rawTable =
                sampledPoint filledTable := by
              unfold sampledPoint
              rw [fresh_filled_key_eq_lookahead stream enough (filler slot)]
            have nextHistory :
                (left ++ [rawTable]).map sampledPoint =
                  (right ++ [filledTable]).map sampledPoint := by
              simp [List.map_append, same, samePoint]
            let draw := consume good 256 stream
            cases accepted : draw.1 with
            | none =>
                simp [SameObservable, run, runFresh, chosen, rightChosen,
                  enough, rawTable, filledTable, draw, accepted, samePoint]
            | some output =>
                have tail := ih (left ++ [rawTable])
                  (right ++ [filledTable]) draw.2.1 nextHistory
                rcases tail with ⟨outputs, remaining, words, reason, points⟩
                simp [SameObservable, run, runFresh, chosen, rightChosen,
                  enough, rawTable, filledTable, draw, accepted,
                  outputs, remaining, words, reason, points, samePoint]
          · simp [SameObservable, run, runFresh, chosen, rightChosen, enough]

theorem initial_fresh_run_observables_eq
    (world : World) (full : List Bool) (filler : Nat → RawTable)
    (fuel : Nat) (stream : List Raw) :
    SameObservable (run world full fuel [] stream)
      (runFresh world full filler fuel [] stream) := by
  exact fresh_run_observables_eq_raw_run world full filler fuel [] [] stream rfl

end Cryptopals.Fault66FreshFilledRun
