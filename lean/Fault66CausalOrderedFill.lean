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
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

noncomputable def orderedFilledTables : List Raw → List RawTable →
    List RawTable
  | _, [] => []
  | raw, filler :: rest =>
      if enough : 256 ≤ raw.length then
        freshFilledTable raw enough filler ::
          orderedFilledTables (consume good 256 raw).2.1 rest
      else []

def blockOfTable (table : RawTable) : Block Raw 256 :=
  List.Vector.ofFn table

private theorem block_of_table_get (block : Block Raw 256) :
    blockOfTable block.get = block := by
  exact List.Vector.ofFn_get block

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
        have blockVal : (blockOfTable filler).val = List.ofFn filler :=
          List.Vector.toList_ofFn filler
        simp only [Cryptopals.FirstAcceptedFreshFiller.filledWindow,
          splice, stoppedCost, blockVal]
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

def transcriptOutputs (tables : List RawTable) : List Raw :=
  tables.filterMap chosenRaw

def transcriptRawWords (tables : List RawTable) : Nat :=
  (tables.map (fun table => stoppedCost good 256 (List.ofFn table))).sum

noncomputable def transcriptReason (world : World) (full : List Bool)
    (history tables : List RawTable) : StopReason :=
  if tables.any exhausted then .sampler
  else if (nextTableSlot world full (history ++ tables)).isNone then
    .controller else .fuel

private theorem transcript_raw_words_nil : transcriptRawWords [] = 0 := rfl

private theorem transcript_raw_words_cons (table : RawTable)
    (rest : List RawTable) :
    transcriptRawWords (table :: rest) =
      stoppedCost good 256 (List.ofFn table) + transcriptRawWords rest := by
  simp only [transcriptRawWords, List.map_cons, List.sum_cons]

theorem filled_table_cost_eq_consume
    (raw : List Raw) (enough : 256 ≤ raw.length)
    (filler : RawTable) :
    stoppedCost good 256 (List.ofFn (freshFilledTable raw enough filler)) =
      (consume good 256 raw).2.2 := by
  have equal : List.ofFn (freshFilledTable raw enough filler) =
      (splice good 256 raw (List.ofFn filler)).1 := by
    rw [fresh_filled_table_as_list]
    simp only [Cryptopals.FirstAcceptedFreshFiller.filledWindow,
      splice, stoppedCost]
  rw [equal]
  exact splice_cost_stable good 256 raw (List.ofFn filler) enough

theorem ordered_run_outputs_eq_transcript
    (world : World) (full : List Bool)
    (fillers history : List RawTable) (raw : List Raw) :
    (runOrdered world full fillers history raw).outputs =
      transcriptOutputs (runOrdered world full fillers history raw).tables := by
  induction fillers generalizing history raw with
  | nil => simp [runOrdered, transcriptOutputs]
  | cons filler rest ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [runOrdered, chosen, transcriptOutputs]
      | some slot =>
          by_cases enough : 256 ≤ raw.length
          · let table := freshFilledTable raw enough filler
            let draw := consume good 256 raw
            have selected := fresh_filled_chosen_raw_eq_consume
              raw enough filler
            cases accepted : draw.1 with
            | none =>
                have failed : chosenRaw table = none := by
                  simpa only [table, draw, accepted] using selected
                simp [runOrdered, chosen, enough, table, draw,
                  accepted, transcriptOutputs, failed]
            | some output =>
                have picked : chosenRaw table = some output := by
                  simpa only [table, draw, accepted] using selected
                have tail := ih (history ++ [table]) draw.2.1
                simp [runOrdered, chosen, enough, table, draw,
                  accepted, transcriptOutputs, picked, tail]
          · simp [runOrdered, chosen, enough, transcriptOutputs]

theorem ordered_run_raw_words_eq_transcript
    (world : World) (full : List Bool)
    (fillers history : List RawTable) (raw : List Raw) :
    (runOrdered world full fillers history raw).rawWords =
      transcriptRawWords (runOrdered world full fillers history raw).tables := by
  induction fillers generalizing history raw with
  | nil => simp only [runOrdered, transcript_raw_words_nil]
  | cons filler rest ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp only [runOrdered, chosen, transcript_raw_words_nil]
      | some slot =>
          by_cases enough : 256 ≤ raw.length
          · let table := freshFilledTable raw enough filler
            let draw := consume good 256 raw
            have cost : stoppedCost good 256 (List.ofFn table) =
                draw.2.2 := by
              simpa only [table, draw] using
                filled_table_cost_eq_consume raw enough filler
            cases accepted : draw.1 with
            | none =>
                have accepted' : (consume good 256 raw).1 = none := by
                  simpa only [draw] using accepted
                simpa only [runOrdered, chosen, dite_eq_left enough,
                  accepted', transcript_raw_words_cons,
                  transcript_raw_words_nil, Nat.add_zero, table, draw]
                  using cost.symm
            | some output =>
                have tail := ih (history ++ [table]) draw.2.1
                have accepted' : (consume good 256 raw).1 = some output := by
                  simpa only [draw] using accepted
                simp only [runOrdered, chosen, dite_eq_left enough,
                  accepted', transcript_raw_words_cons]
                exact congrArg₂ Nat.add cost.symm tail
          · simp only [runOrdered, chosen, dite_eq_right enough,
              transcript_raw_words_nil]

theorem ordered_run_reason_eq_transcript
    (world : World) (full : List Bool)
    (fillers history : List RawTable) (raw : List Raw)
    (enough : 256 * fillers.length ≤ raw.length) :
    (runOrdered world full fillers history raw).reason =
      transcriptReason world full history
        (runOrdered world full fillers history raw).tables := by
  induction fillers generalizing history raw with
  | nil => simp [runOrdered, transcriptReason]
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
      | none => simp [runOrdered, chosen, transcriptReason]
      | some slot =>
          cases accepted : draw.1 with
          | none =>
              have failed : exhausted table = true := by
                simp [exhausted, table, draw,
                  fresh_filled_chosen_raw_eq_consume, accepted]
              simp [runOrdered, chosen, enoughFirst, draw, accepted,
                transcriptReason, table, failed]
          | some output =>
              have passed : exhausted table = false := by
                simp [exhausted, table, draw,
                  fresh_filled_chosen_raw_eq_consume, accepted]
              have tail := ih (history ++ [table]) draw.2.1 enoughTail
              simp [runOrdered, chosen, enoughFirst, draw, accepted,
                transcriptReason, table, passed, List.any_cons,
                List.append_assoc, tail]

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

theorem raw_outputs_and_cost_eq_spliced_stopped
    (world : World) (full : List Bool)
    (tapeLength : Nat) (capBound : 256 ≤ tapeLength)
    (raw extra : List Raw) (tape : Tape Raw tapeLength)
    (tapeEq : tape.val = raw ++ extra)
    (fillers : List RawTable)
    (enough : 256 * fillers.length ≤ raw.length) :
    let stopped := observedFromSequence (stopAtExhaustion world full) []
      fillers.length
      ((run good 256 tapeLength capBound tape
        (fillers.map blockOfTable)).1.map
          (fun block => block.get))
    (Fault66CausalRawRun.run world full fillers.length [] raw).outputs =
        transcriptOutputs stopped ∧
      (Fault66CausalRawRun.run world full fillers.length [] raw).rawWords =
        transcriptRawWords stopped := by
  have observable := initial_ordered_run_observables_eq
    world full fillers raw
  have visits := ordered_run_tables_eq_stopped_sequence
    world full fillers [] raw enough rfl
  have sourceTables := spliced_tables_eq_ordered_filled
    tapeLength capBound raw extra tape tapeEq fillers enough
  constructor
  · calc
      (Fault66CausalRawRun.run world full fillers.length [] raw).outputs =
          (runOrdered world full fillers [] raw).outputs := observable.1
      _ = transcriptOutputs (runOrdered world full fillers [] raw).tables :=
        ordered_run_outputs_eq_transcript world full fillers [] raw
      _ = transcriptOutputs
          (observedFromSequence (stopAtExhaustion world full) []
            fillers.length (orderedFilledTables raw fillers)) :=
        congrArg transcriptOutputs visits
      _ = _ := by rw [sourceTables]
  · calc
      (Fault66CausalRawRun.run world full fillers.length [] raw).rawWords =
          (runOrdered world full fillers [] raw).rawWords :=
        observable.2.2.1
      _ = transcriptRawWords (runOrdered world full fillers [] raw).tables :=
        ordered_run_raw_words_eq_transcript world full fillers [] raw
      _ = transcriptRawWords
          (observedFromSequence (stopAtExhaustion world full) []
            fillers.length (orderedFilledTables raw fillers)) :=
        congrArg transcriptRawWords visits
      _ = _ := by rw [sourceTables]

structure CausalSummary where
  points : List Point
  outputs : List Raw
  rawWords : Nat
  reason : StopReason
  deriving DecidableEq

noncomputable def rawSummary (report : Report) : CausalSummary :=
  ⟨report.tables.map sampledPoint, report.outputs,
    report.rawWords, report.reason⟩

noncomputable def transcriptSummary (world : World) (full : List Bool)
    (tables : List RawTable) : CausalSummary :=
  ⟨tables.map sampledPoint, transcriptOutputs tables,
    transcriptRawWords tables, transcriptReason world full [] tables⟩

theorem raw_summary_eq_spliced_stopped
    (world : World) (full : List Bool)
    (tapeLength : Nat) (capBound : 256 ≤ tapeLength)
    (raw extra : List Raw) (tape : Tape Raw tapeLength)
    (tapeEq : tape.val = raw ++ extra)
    (fillers : List RawTable)
    (enough : 256 * fillers.length ≤ raw.length) :
    rawSummary
      (Fault66CausalRawRun.run world full fillers.length [] raw) =
    transcriptSummary world full
      (observedFromSequence (stopAtExhaustion world full) []
        fillers.length
        ((run good 256 tapeLength capBound tape
          (fillers.map blockOfTable)).1.map
            (fun block => block.get))) := by
  have points := raw_visit_points_eq_spliced_stopped
    world full tapeLength capBound raw extra tape tapeEq fillers enough
  have outputsAndCost := raw_outputs_and_cost_eq_spliced_stopped
    world full tapeLength capBound raw extra tape tapeEq fillers enough
  have observable := initial_ordered_run_observables_eq
    world full fillers raw
  have reason := ordered_run_reason_eq_transcript
    world full fillers [] raw enough
  have visits := ordered_run_tables_eq_stopped_sequence
    world full fillers [] raw enough rfl
  have sourceTables := spliced_tables_eq_ordered_filled
    tapeLength capBound raw extra tape tapeEq fillers enough
  have reasonEq :
      (Fault66CausalRawRun.run world full fillers.length [] raw).reason =
      transcriptReason world full []
        (observedFromSequence (stopAtExhaustion world full) []
          fillers.length
          ((run good 256 tapeLength capBound tape
            (fillers.map blockOfTable)).1.map
              (fun block => block.get))) := by
    calc
      (Fault66CausalRawRun.run world full fillers.length [] raw).reason =
          (runOrdered world full fillers [] raw).reason :=
        observable.2.2.2.1
      _ = transcriptReason world full []
          (runOrdered world full fillers [] raw).tables := reason
      _ = transcriptReason world full []
          (observedFromSequence (stopAtExhaustion world full) []
            fillers.length (orderedFilledTables raw fillers)) :=
        congrArg (transcriptReason world full []) visits
      _ = _ := by rw [sourceTables]
  cases outputsAndCost with
  | intro outputEq costEq =>
      simp only [rawSummary, transcriptSummary,
        points, outputEq, costEq, reasonEq]

private theorem full_tape_cap_bound : 256 ≤ 256 * requests := by
  unfold requests
  rw [Cryptopals.Fault66AdaptiveHazardBudget.allocated_trials_exact]
  decide

theorem full_raw_tape_summary_eq_spliced_stopped
    (world : World) (full : List Bool)
    (rawTape : Tape Raw (256 * requests))
    (fillers : List.Vector RawTable requests) :
    rawSummary
      (Fault66CausalRawRun.run world full requests [] rawTape.val) =
    transcriptSummary world full
      (observedFromSequence (stopAtExhaustion world full) [] requests
        ((run good 256 (256 * requests) full_tape_cap_bound rawTape
          (fillers.val.map blockOfTable)).1.map
            (fun block => block.get))) := by
  have enough : 256 * fillers.val.length ≤ rawTape.val.length := by
    rw [fillers.property, rawTape.property]
  have pathwise := raw_summary_eq_spliced_stopped
    world full (256 * requests) full_tape_cap_bound
    rawTape.val [] rawTape (by simp) fillers.val enough
  simpa only [fillers.property] using pathwise

end Cryptopals.Fault66CausalOrderedFill
