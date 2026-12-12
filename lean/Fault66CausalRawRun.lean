import Fault66CausalControllerFreshness
import Fault66NativeRawStreamWindow
import FirstAcceptedStreamWindows

set_option autoImplicit false
set_option Elab.async false

/-! A finite online raw-word run. Each candidate request takes the next
    reserved slot from the observed table history, reads one capped 256-word
    window, and stops immediately at the first sampler failure. -/
namespace Cryptopals.Fault66CausalRawRun

open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66CausalControllerFreshness
open Cryptopals.Fault66NativeRawStreamWindow
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.FiniteAdaptiveStreamReplay
open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamWindows
open Cryptopals.FiniteVisitAssignment
open Cryptopals.Fault66CausalPointController
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66CausalPointTableBridge

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

inductive StopReason where
  | controller
  | fuel
  | sampler
  | shortStream
  deriving DecidableEq

structure Report where
  tables : List RawTable
  outputs : List Raw
  remaining : List Raw
  rawWords : Nat
  reason : StopReason

noncomputable def run (world : World) (full : List Bool) :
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
      | some _ =>
          if enough : 256 ≤ stream.length then
            let table := rawWindow stream enough
            let draw := consume good 256 stream
            match draw.1 with
            | none =>
                { tables := [table], outputs := [],
                  remaining := draw.2.1, rawWords := draw.2.2,
                  reason := .sampler }
            | some output =>
                let later := run world full fuel
                  (history ++ [table]) draw.2.1
                { tables := table :: later.tables,
                  outputs := output :: later.outputs,
                  remaining := later.remaining,
                  rawWords := draw.2.2 + later.rawWords,
                  reason := later.reason }
          else
            { tables := [], outputs := [], remaining := stream,
              rawWords := 0, reason := .shortStream }

theorem run_visits_every_table (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw) :
    (visitsFromValues (nextTableSlot world full) history
      (run world full fuel history stream).tables).length =
        (run world full fuel history stream).tables.length := by
  induction fuel generalizing history stream with
  | zero => simp [run, visitsFromValues]
  | succ previous ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen, visitsFromValues]
      | some slot =>
          by_cases enough : 256 ≤ stream.length
          · let table := rawWindow stream enough
            let draw := consume good 256 stream
            cases accepted : draw.1 with
            | none =>
                simp [run, chosen, enough, draw,
                  accepted, visitsFromValues]
            | some output =>
                have tail := ih (history ++ [table]) draw.2.1
                simpa [run, chosen, enough, table, draw,
                  accepted, visitsFromValues] using
                    congrArg Nat.succ tail
          · simp [run, chosen, enough, visitsFromValues]

theorem run_stream_accounting (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw) :
    (run world full fuel history stream).remaining.length +
      (run world full fuel history stream).rawWords = stream.length := by
  induction fuel generalizing history stream with
  | zero => simp [run]
  | succ previous ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen]
      | some slot =>
          by_cases enough : 256 ≤ stream.length
          · let table := rawWindow stream enough
            let draw := consume good 256 stream
            have consumed : draw.2.1.length + draw.2.2 = stream.length :=
              consume_length_conservation good 256 stream
            cases accepted : draw.1 with
            | none => simpa [run, chosen, enough, table, draw, accepted]
                using consumed
            | some output =>
                have tail := ih (history ++ [table]) draw.2.1
                have combined :
                    (run world full previous (history ++ [table])
                      draw.2.1).remaining.length +
                      (draw.2.2 +
                        (run world full previous (history ++ [table])
                          draw.2.1).rawWords) = stream.length := by omega
                simpa [run, chosen, enough, draw, accepted] using combined
          · simp [run, chosen, enough]

theorem run_words_le_fuel (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw) :
    (run world full fuel history stream).rawWords ≤ 256 * fuel := by
  induction fuel generalizing history stream with
  | zero => simp [run]
  | succ previous ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen]
      | some slot =>
          by_cases enough : 256 ≤ stream.length
          · let table := rawWindow stream enough
            let draw := consume good 256 stream
            have firstCost : draw.2.2 ≤ 256 :=
              consume_cost_le_cap good 256 stream
            cases accepted : draw.1 with
            | none =>
                simpa [run, chosen, enough, draw, accepted] using
                  Nat.le_trans firstCost (by omega : 256 ≤ 256 * (previous + 1))
            | some output =>
                have later := ih (history ++ [table]) draw.2.1
                have combined : draw.2.2 +
                    (run world full previous (history ++ [table])
                      draw.2.1).rawWords ≤ 256 * (previous + 1) := by omega
                simpa [run, chosen, enough, draw, accepted] using combined
          · simp [run, chosen, enough]

theorem run_no_short_of_enough (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw)
    (enough : 256 * fuel ≤ stream.length) :
    (run world full fuel history stream).reason ≠
      StopReason.shortStream := by
  induction fuel generalizing history stream with
  | zero =>
      cases chosen : nextTableSlot world full history <;>
        simp [run, chosen]
  | succ previous ih =>
      have firstEnough : 256 ≤ stream.length := by omega
      let table := rawWindow stream firstEnough
      let draw := consume good 256 stream
      have firstCost : draw.2.2 ≤ 256 :=
        consume_cost_le_cap good 256 stream
      have conserved : draw.2.1.length + draw.2.2 = stream.length :=
        consume_length_conservation good 256 stream
      have laterEnough : 256 * previous ≤ draw.2.1.length := by omega
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen]
      | some slot =>
          cases accepted : draw.1 with
          | none => simp [run, chosen, firstEnough, draw, accepted]
          | some output =>
              have tail := ih (history ++ [table]) draw.2.1 laterEnough
              simpa [run, chosen, firstEnough, draw, accepted] using tail

theorem full_visits_force_ordinal_growth {G : Type*}
    (target : Nat → G → Option Bool) (observe : Nat → G → Bool)
    (history values : List G)
    (full : (visitsFromValues (nextSlot target observe)
      history values).length = values.length) :
    ordinal (stateAfter target observe history) + values.length ≤
      ordinal (stateAfter target observe (history ++ values)) := by
  induction values generalizing history with
  | nil => simp
  | cons point rest ih =>
      cases chosen : nextSlot target observe history with
      | none => simp [visitsFromValues, chosen] at full
      | some slot =>
          have live := (chosen_slot_eq_ordinal target observe
            history slot chosen).1
          have tailFull :
              (visitsFromValues (nextSlot target observe)
                (history ++ [point]) rest).length = rest.length := by
            simpa [visitsFromValues, chosen] using full
          have later := ih (history ++ [point]) tailFull
          have step := ordinal_advance_strict target observe
            (stateAfter target observe history) point live
          rw [state_after_append] at later
          have appendEq : history ++ (point :: rest) =
              (history ++ [point]) ++ rest := by simp [List.append_assoc]
          rw [appendEq]
          simp only [List.length_cons]
          omega

theorem run_fuel_requires_next_slot (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw)
    (stopped : (run world full fuel history stream).reason =
      StopReason.fuel) :
    (run world full fuel history stream).tables.length = fuel ∧
      nextTableSlot world full
        (history ++ (run world full fuel history stream).tables) ≠ none := by
  induction fuel generalizing history stream with
  | zero =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen] at stopped
      | some slot =>
          exact ⟨by simp [run, chosen], by simp [run, chosen]⟩
  | succ previous ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen] at stopped
      | some slot =>
          by_cases enough : 256 ≤ stream.length
          · let table := rawWindow stream enough
            let draw := consume good 256 stream
            cases accepted : draw.1 with
            | none => simp [run, chosen, enough, draw, accepted] at stopped
            | some output =>
                have tailStopped :
                    (run world full previous (history ++ [table])
                      draw.2.1).reason = StopReason.fuel := by
                  simpa [run, chosen, enough, draw, accepted] using stopped
                obtain ⟨tailLength, tailActive⟩ :=
                  ih (history ++ [table]) draw.2.1 tailStopped
                constructor
                · simpa [run, chosen, enough, draw,
                    accepted, tailLength]
                · simpa [run, chosen, enough, draw, accepted,
                    List.append_assoc] using tailActive
          · simp [run, chosen, enough] at stopped

theorem full_budget_cannot_stop_for_fuel
    (world : World) (full : List Bool) (stream : List Raw) :
    (run world full requests [] stream).reason ≠ StopReason.fuel := by
  intro stopped
  obtain ⟨tableCount, nextExists⟩ :=
    run_fuel_requires_next_slot world full requests [] stream stopped
  let tables := (run world full requests [] stream).tables
  have fullVisits := run_visits_every_table world full requests [] stream
  have pointVisits :
      (visitsFromValues
        (nextSlot (actualTarget world full) (actualObserve world full))
        [] (tables.map sampledPoint)).length =
          (tables.map sampledPoint).length := by
    simpa only [visits_from_tables_eq_points, List.map_nil,
      List.length_map, tables] using fullVisits
  have growth := full_visits_force_ordinal_growth
    (actualTarget world full) (actualObserve world full)
    [] (tables.map sampledPoint) pointVisits
  have lower : requests ≤
      ordinal (stateAfter (actualTarget world full)
        (actualObserve world full) (tables.map sampledPoint)) := by
    have tableCount' : tables.length = requests := tableCount
    simpa [ordinal, stateAfter, tableCount'] using growth
  have nextSome : ∃ slot, nextTableSlot world full tables = some slot := by
    cases h : nextTableSlot world full tables with
    | none => exact False.elim (nextExists (by simpa [tables] using h))
    | some slot => exact ⟨slot, rfl⟩
  obtain ⟨slot, chosen⟩ := nextSome
  have bound := next_table_slot_is_reserved world full tables slot chosen
  have equal := (chosen_slot_eq_ordinal
    (actualTarget world full) (actualObserve world full)
    (tables.map sampledPoint) slot chosen).2
  rw [equal] at bound
  exact (Nat.not_lt_of_ge lower) bound

theorem full_run_is_controller_or_sampler
    (world : World) (full : List Bool) (stream : List Raw)
    (enough : 256 * requests ≤ stream.length) :
    (run world full requests [] stream).reason =
        StopReason.controller ∨
      (run world full requests [] stream).reason =
        StopReason.sampler := by
  have noFuel := full_budget_cannot_stop_for_fuel world full stream
  have noShort := run_no_short_of_enough world full requests [] stream enough
  cases reason : (run world full requests [] stream).reason with
  | controller => exact Or.inl rfl
  | fuel => exact False.elim (noFuel reason)
  | sampler => exact Or.inr rfl
  | shortStream => exact False.elim (noShort reason)

theorem full_run_raw_word_budget
    (world : World) (full : List Bool) (stream : List Raw) :
    (run world full requests [] stream).rawWords ≤
      256 * requests :=
  run_words_le_fuel world full requests [] stream

theorem run_successful_prefix_matches_outputs
    (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw) :
    List.Forall₂ (fun table output => chosenRaw table = some output)
      ((run world full fuel history stream).tables.take
        (run world full fuel history stream).outputs.length)
      (run world full fuel history stream).outputs := by
  induction fuel generalizing history stream with
  | zero => simp [run]
  | succ previous ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen]
      | some slot =>
          by_cases enough : 256 ≤ stream.length
          · let table := rawWindow stream enough
            let draw := consume good 256 stream
            cases accepted : draw.1 with
            | none => simp [run, chosen, enough, draw, accepted]
            | some output =>
                have selected : chosenRaw table = some output := by
                  simpa only [table, draw, accepted] using
                    chosen_raw_matches_stream stream enough
                have tail := ih (history ++ [table]) draw.2.1
                have joined : List.Forall₂
                    (fun candidate raw => chosenRaw candidate = some raw)
                    (table :: (run world full previous
                      (history ++ [table]) draw.2.1).tables.take
                      (run world full previous
                        (history ++ [table]) draw.2.1).outputs.length)
                    (output :: (run world full previous
                      (history ++ [table]) draw.2.1).outputs) :=
                  .cons selected tail
                simpa [run, chosen, enough, draw, accepted] using joined
          · simp [run, chosen, enough]

theorem run_sampler_has_first_exhausted_table
    (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw)
    (aborted : (run world full fuel history stream).reason =
      StopReason.sampler) :
    ∃ before failed,
      (run world full fuel history stream).tables = before ++ [failed] ∧
      chosenRaw failed = none ∧
      before.length =
        (run world full fuel history stream).outputs.length := by
  induction fuel generalizing history stream with
  | zero =>
      cases chosen : nextTableSlot world full history <;>
        simp [run, chosen] at aborted
  | succ previous ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen] at aborted
      | some slot =>
          by_cases enough : 256 ≤ stream.length
          · let table := rawWindow stream enough
            let draw := consume good 256 stream
            cases accepted : draw.1 with
            | none =>
                have rejected : chosenRaw table = none := by
                  simpa only [table, draw, accepted] using
                    chosen_raw_matches_stream stream enough
                exact ⟨[], table, by simp [run, chosen, enough,
                  table, draw, accepted], rejected,
                  by simp [run, chosen, enough, draw, accepted]⟩
            | some output =>
                have tailAbort :
                    (run world full previous (history ++ [table])
                      draw.2.1).reason = StopReason.sampler := by
                  simpa [run, chosen, enough, draw,
                    accepted] using aborted
                obtain ⟨before, failed, split, rejected, count⟩ :=
                  ih (history ++ [table]) draw.2.1 tailAbort
                exact ⟨table :: before, failed,
                  by simp [run, chosen, enough, table, draw,
                    accepted, split], rejected,
                  by simpa [run, chosen, enough, table, draw,
                    accepted] using congrArg Nat.succ count⟩
          · simp [run, chosen, enough] at aborted

private theorem run_success_step
    (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw)
    (slot : Nat) (chosen : nextTableSlot world full history = some slot)
    (enough : 256 ≤ stream.length) (output : Raw)
    (accepted : (consume good 256 stream).1 = some output) :
    run world full (fuel + 1) history stream =
      let table := rawWindow stream enough
      let draw := consume good 256 stream
      let later := run world full fuel (history ++ [table]) draw.2.1
      { tables := table :: later.tables,
        outputs := output :: later.outputs,
        remaining := later.remaining,
        rawWords := draw.2.2 + later.rawWords,
        reason := later.reason } := by
  simp [run, chosen, enough, accepted]

theorem controller_stop_matches_sequential_consume
    (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw)
    (stopped : (run world full fuel history stream).reason =
      StopReason.controller) :
    consumeMany good 256 (run world full fuel history stream).tables.length
        stream =
      some ((run world full fuel history stream).outputs,
        (run world full fuel history stream).remaining,
        (run world full fuel history stream).rawWords) := by
  induction fuel generalizing history stream with
  | zero =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen, consumeMany]
      | some slot => simp [run, chosen] at stopped
  | succ previous ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen, consumeMany]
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
                have tailRun := ih (history ++ [table]) draw.2.1 tailStop
                rw [run_success_step world full previous history stream
                  slot chosen enough output (by simpa [draw] using accepted)]
                simp only [List.length_cons, consumeMany]
                simp only [table, draw] at tailRun
                rw [tailRun]
                simp [show (consume good 256 stream).1 = some output by
                  simpa [draw] using accepted]
          · simp [run, chosen, enough] at stopped

theorem sampler_stop_matches_sequential_failure
    (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw)
    (stopped : (run world full fuel history stream).reason =
      StopReason.sampler) :
    consumeMany good 256 (run world full fuel history stream).tables.length
        stream = none := by
  induction fuel generalizing history stream with
  | zero =>
      cases chosen : nextTableSlot world full history <;>
        simp [run, chosen] at stopped
  | succ previous ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen] at stopped
      | some slot =>
          by_cases enough : 256 ≤ stream.length
          · let table := rawWindow stream enough
            let draw := consume good 256 stream
            cases accepted : draw.1 with
            | none => simp [run, chosen, enough, draw, accepted,
                consumeMany]
            | some output =>
                have tailStop :
                    (run world full previous (history ++ [table])
                      draw.2.1).reason = StopReason.sampler := by
                  simpa [run, chosen, enough, draw, accepted] using stopped
                have tailRun := ih (history ++ [table]) draw.2.1 tailStop
                rw [run_success_step world full previous history stream
                  slot chosen enough output (by simpa [draw] using accepted)]
                simp only [List.length_cons, consumeMany]
                simp only [table, draw] at tailRun
                rw [tailRun]
                simp [show (consume good 256 stream).1 = some output by
                  simpa [draw] using accepted]
          · simp [run, chosen, enough] at stopped

theorem run_admits_exact_indexed_replay
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable) (fuel : Nat) (stream : List Raw) :
    ∃ assigned : Fin requests → RawTable,
      visitsFromOracle (nextTableSlot world full)
          (atFin assigned fallback) []
          (run world full fuel [] stream).tables.length =
        visitsFromValues (nextTableSlot world full) []
          (run world full fuel [] stream).tables ∧
      (visitsFromValues (nextTableSlot world full) []
        (run world full fuel [] stream).tables).map
          (atFin assigned fallback) =
        (run world full fuel [] stream).tables ∧
      ∀ slot : Fin requests,
        slot.val ∉ visitsFromValues (nextTableSlot world full) []
          (run world full fuel [] stream).tables →
          assigned slot = fallback slot.val := by
  obtain ⟨assigned, replay, values, untouched⟩ :=
    arbitrary_tables_admit_causal_indexed_replay world full fallback
      (run world full fuel [] stream).tables
  have fullLength := run_visits_every_table world full fuel [] stream
  rw [fullLength, List.take_length] at values
  exact ⟨assigned, replay, values, untouched⟩

end Cryptopals.Fault66CausalRawRun
