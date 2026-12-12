import Fault66CausalStopEventTransport
import Fault66FreshFilledRun
import FirstAcceptedSpliceTableAgreement
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! Precompute one lazily filled full table per request from a sequential raw
    stream and independent fillers. The causal controller visits exactly the
    prefix through the first exhausted table. -/
namespace Cryptopals.Fault66CausalOrderedFill

open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66FreshFillerWindow
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamWindows
open Cryptopals.FiniteSequentialAdaptiveLaw
open Cryptopals.Fault66CausalStopEventTransport
open Cryptopals.FiniteSequentialStopOnValue
open Cryptopals.FirstAcceptedSpliceTableAgreement
open Cryptopals.FirstAcceptedVariableSplice
open Cryptopals.FirstAcceptedSpliceSequence
open Cryptopals.FirstAcceptedStoppedSwap
open Cryptopals.Fault66FreshFilledRun
open Cryptopals.Fault66NativeRawStreamWindow

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw

noncomputable def orderedFilledTables : List Raw → List RawTable →
    List RawTable
  | _, [] => []
  | raw, filler :: rest =>
      if enough : 256 ≤ raw.length then
        freshFilledTable raw enough filler ::
          orderedFilledTables (consume good 256 raw).2.1 rest
      else []

def blockOfTable (table : RawTable) : Block Raw 256 :=
  ⟨List.ofFn table, List.length_ofFn⟩

private theorem block_ofFn_get (block : Block Raw 256) :
    List.ofFn block.get = block.val := by
  calc
    List.ofFn block.get = (List.Vector.ofFn block.get).toList :=
      (List.Vector.toList_ofFn block.get).symm
    _ = block.val := congrArg List.Vector.toList
      (List.Vector.ofFn_get block)

theorem ordered_filled_as_spliced_lists
    (raw : List Raw) (fillers : List RawTable)
    (enough : 256 * fillers.length ≤ raw.length) :
    (orderedFilledTables raw fillers).map List.ofFn =
      rawFilledTables good 256 raw (fillers.map blockOfTable) := by
  induction fillers generalizing raw with
  | nil => rfl
  | cons filler rest ih =>
      have enoughFirst : 256 ≤ raw.length := by
        simp only [List.length_cons] at enough
        omega
      let draw := consume good 256 raw
      have tailLength : draw.2.1.length + draw.2.2 = raw.length :=
        consume_length_conservation good 256 raw
      have costBound : draw.2.2 ≤ 256 := consume_cost_le_cap good 256 raw
      have enoughTail : 256 * rest.length ≤ draw.2.1.length := by
        simp only [List.length_cons] at enough
        omega
      have head : List.ofFn (freshFilledTable raw enoughFirst filler) =
          (splice good 256 raw (blockOfTable filler).val).1 := by
        rw [fresh_filled_table_as_list]
        simp only [Cryptopals.FirstAcceptedFreshFiller.filledWindow,
          splice, stoppedCost, blockOfTable]
      have tail := ih draw.2.1 enoughTail
      simp only [orderedFilledTables, dite_eq_left enoughFirst, List.map_cons,
        rawFilledTables]
      exact congrArg₂ List.cons head tail

theorem spliced_sequence_eq_ordered_filled_lists
    (tapeLength : Nat) (capBound : 256 ≤ tapeLength)
    (raw extra : List Raw) (tape : Tape Raw tapeLength)
    (tapeEq : tape.val = raw ++ extra)
    (fillers : List RawTable)
    (enough : 256 * fillers.length ≤ raw.length) :
    (run good 256 tapeLength capBound tape
      (fillers.map blockOfTable)).1.map Subtype.val =
        (orderedFilledTables raw fillers).map List.ofFn := by
  have spliced := sequence_tables_eq_raw_filled good 256 tapeLength
    capBound raw extra tape tapeEq (fillers.map blockOfTable) (by
      simpa only [List.length_map] using enough)
  exact spliced.trans (ordered_filled_as_spliced_lists raw fillers enough).symm

theorem spliced_tables_eq_ordered_filled
    (tapeLength : Nat) (capBound : 256 ≤ tapeLength)
    (raw extra : List Raw) (tape : Tape Raw tapeLength)
    (tapeEq : tape.val = raw ++ extra)
    (fillers : List RawTable)
    (enough : 256 * fillers.length ≤ raw.length) :
    (run good 256 tapeLength capBound tape
      (fillers.map blockOfTable)).1.map (fun block => block.get) =
        orderedFilledTables raw fillers := by
  apply (List.map_injective_iff.mpr
    (List.ofFn_injective : Function.Injective
      (List.ofFn : RawTable → List Raw)))
  simp only [List.map_map, Function.comp_def, block_ofFn_get]
  exact spliced_sequence_eq_ordered_filled_lists tapeLength capBound
    raw extra tape tapeEq fillers enough

noncomputable def runOrdered (world : World) (full : List Bool) :
    List RawTable → List RawTable → List Raw → Report
  | [], history, raw =>
      { tables := [], outputs := [], remaining := raw, rawWords := 0,
        reason := if (nextTableSlot world full history).isNone then
          .controller else .fuel }
  | filler :: rest, history, raw =>
      match nextTableSlot world full history with
      | none =>
          { tables := [], outputs := [], remaining := raw,
            rawWords := 0, reason := .controller }
      | some _ =>
          if enough : 256 ≤ raw.length then
            let table := freshFilledTable raw enough filler
            let draw := consume good 256 raw
            match draw.1 with
            | none =>
                { tables := [table], outputs := [],
                  remaining := draw.2.1, rawWords := draw.2.2,
                  reason := .sampler }
            | some output =>
                let later := runOrdered world full rest
                  (history ++ [table]) draw.2.1
                { tables := table :: later.tables,
                  outputs := output :: later.outputs,
                  remaining := later.remaining,
                  rawWords := draw.2.2 + later.rawWords,
                  reason := later.reason }
          else
            { tables := [], outputs := [], remaining := raw,
              rawWords := 0, reason := .shortStream }

theorem ordered_run_tables_eq_stopped_sequence
    (world : World) (full : List Bool)
    (fillers history : List RawTable) (raw : List Raw)
    (enough : 256 * fillers.length ≤ raw.length)
    (clean : history.any exhausted = false) :
    (runOrdered world full fillers history raw).tables =
      observedFromSequence (stopAtExhaustion world full) history
        fillers.length (orderedFilledTables raw fillers) := by
  induction fillers generalizing history raw with
  | nil => simp [runOrdered, observedFromSequence]
  | cons filler rest ih =>
      have enoughFirst : 256 ≤ raw.length := by
        simp only [List.length_cons] at enough
        omega
      let table := freshFilledTable raw enoughFirst filler
      let draw := consume good 256 raw
      have tailLength : draw.2.1.length + draw.2.2 = raw.length :=
        consume_length_conservation good 256 raw
      have costBound : draw.2.2 ≤ 256 := consume_cost_le_cap good 256 raw
      have enoughTail : 256 * rest.length ≤ draw.2.1.length := by
        simp only [List.length_cons] at enough
        omega
      cases chosen : nextTableSlot world full history with
      | none =>
          simp [runOrdered, orderedFilledTables, enoughFirst,
            observedFromSequence, stopAtExhaustion, stopNext,
            Cryptopals.Fault66CausalTranscriptMass.finiteNext,
            clean, chosen]
      | some slot =>
          cases accepted : draw.1 with
          | none =>
              have failed : exhausted table = true := by
                simp [exhausted, table, draw,
                  fresh_filled_chosen_raw_eq_consume, accepted]
              have nextFailed : (history ++ [table]).any exhausted = true := by
                simp [List.any_append, failed]
              have stopped (n : Nat) (source : List RawTable) :
                  observedFromSequence (stopAtExhaustion world full)
                    (history ++ [table]) n source = [] := by
                cases n <;> cases source <;>
                  simp [observedFromSequence, stopAtExhaustion,
                    stopNext, nextFailed]
              simp [runOrdered, orderedFilledTables, enoughFirst,
                observedFromSequence, stopAtExhaustion, stopNext,
                Cryptopals.Fault66CausalTranscriptMass.finiteNext,
                clean, chosen, draw, accepted]
              exact stopped _ _
          | some output =>
              have passed : exhausted table = false := by
                simp [exhausted, table, draw,
                  fresh_filled_chosen_raw_eq_consume, accepted]
              have nextClean : (history ++ [table]).any exhausted = false := by
                simp [List.any_append, clean, passed]
              have tail := ih (history ++ [table]) draw.2.1
                enoughTail nextClean
              simp [runOrdered, orderedFilledTables, enoughFirst,
                observedFromSequence, stopAtExhaustion, stopNext,
                Cryptopals.Fault66CausalTranscriptMass.finiteNext,
                clean, chosen, draw, accepted]
              exact tail

theorem ordered_run_observables_eq_raw_run
    (world : World) (full : List Bool)
    (fillers : List RawTable) (left right : List RawTable)
    (raw : List Raw)
    (same : left.map sampledPoint = right.map sampledPoint) :
    SameObservable
      (Fault66CausalRawRun.run world full fillers.length left raw)
      (runOrdered world full fillers right raw) := by
  induction fillers generalizing left right raw with
  | nil =>
      have chosen := next_table_slot_of_same_points world full left right same
      simp [SameObservable, Fault66CausalRawRun.run, runOrdered, chosen]
  | cons filler rest ih =>
      have nextEq := next_table_slot_of_same_points world full left right same
      cases chosen : nextTableSlot world full left with
      | none =>
          have rightChosen : nextTableSlot world full right = none :=
            nextEq.symm.trans chosen
          simp [SameObservable, Fault66CausalRawRun.run, runOrdered,
            chosen, rightChosen]
      | some slot =>
          have rightChosen : nextTableSlot world full right = some slot :=
            nextEq.symm.trans chosen
          by_cases enough : 256 ≤ raw.length
          · let rawTable := rawWindow raw enough
            let filledTable := freshFilledTable raw enough filler
            have samePoint : sampledPoint rawTable =
                sampledPoint filledTable := by
              unfold sampledPoint
              rw [fresh_filled_key_eq_lookahead raw enough filler]
            have nextHistory :
                (left ++ [rawTable]).map sampledPoint =
                  (right ++ [filledTable]).map sampledPoint := by
              simp [List.map_append, same, samePoint]
            let draw := consume good 256 raw
            cases accepted : draw.1 with
            | none =>
                simp [SameObservable, Fault66CausalRawRun.run,
                  runOrdered, chosen, rightChosen, enough, rawTable,
                  filledTable, draw, accepted, samePoint]
            | some output =>
                have tail := ih (left ++ [rawTable])
                  (right ++ [filledTable]) draw.2.1 nextHistory
                rcases tail with
                  ⟨outputs, remaining, words, reason, points⟩
                simp [SameObservable, Fault66CausalRawRun.run,
                  runOrdered, chosen, rightChosen, enough, rawTable,
                  filledTable, draw, accepted, outputs, remaining,
                  words, reason, points, samePoint]
          · simp [SameObservable, Fault66CausalRawRun.run,
              runOrdered, chosen, rightChosen, enough]

theorem initial_ordered_run_observables_eq
    (world : World) (full : List Bool)
    (fillers : List RawTable) (raw : List Raw) :
    SameObservable
      (Fault66CausalRawRun.run world full fillers.length [] raw)
      (runOrdered world full fillers [] raw) := by
  exact ordered_run_observables_eq_raw_run world full fillers [] [] raw rfl

theorem raw_visit_points_eq_spliced_stopped
    (world : World) (full : List Bool)
    (tapeLength : Nat) (capBound : 256 ≤ tapeLength)
    (raw extra : List Raw) (tape : Tape Raw tapeLength)
    (tapeEq : tape.val = raw ++ extra)
    (fillers : List RawTable)
    (enough : 256 * fillers.length ≤ raw.length) :
    (Fault66CausalRawRun.run world full fillers.length [] raw).tables.map
        sampledPoint =
      (observedFromSequence (stopAtExhaustion world full) []
        fillers.length
        ((run good 256 tapeLength capBound tape
          (fillers.map blockOfTable)).1.map
            (fun block => block.get))).map sampledPoint := by
  have observable := initial_ordered_run_observables_eq
    world full fillers raw
  have visits := ordered_run_tables_eq_stopped_sequence
    world full fillers [] raw enough rfl
  have sourceTables := spliced_tables_eq_ordered_filled
    tapeLength capBound raw extra tape tapeEq fillers enough
  calc
    (Fault66CausalRawRun.run world full fillers.length [] raw).tables.map
        sampledPoint =
      (runOrdered world full fillers [] raw).tables.map sampledPoint :=
        observable.2.2.2.2
    _ = (observedFromSequence (stopAtExhaustion world full) []
          fillers.length (orderedFilledTables raw fillers)).map
            sampledPoint := congrArg (List.map sampledPoint) visits
    _ = (observedFromSequence (stopAtExhaustion world full) []
          fillers.length
          ((run good 256 tapeLength capBound tape
            (fillers.map blockOfTable)).1.map
              (fun block => block.get))).map sampledPoint := by
        rw [sourceTables]

end Cryptopals.Fault66CausalOrderedFill
