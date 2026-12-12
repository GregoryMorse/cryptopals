import Fault66CausalOrderedFill
import FiniteSourceEquivUniform
import FiniteEquivProductMarginal
import Fault66CausalSummaryLaw

set_option autoImplicit false
set_option Elab.async false

/-! The fixed full-budget raw tape plus one independent table-shaped filler
    per reserved request is bijective with a full uniform table vector plus
    a residual tape. This specializes the stopped-splice sequence equivalence
    to the exact Challenge 66 raw-word budget. -/
namespace Cryptopals.Fault66FullRawSourceEquiv

open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.FirstAcceptedSpliceSequence
open Cryptopals.Fault66CausalStopEventTransport
open Cryptopals.FiniteSequentialAdaptiveLaw
open Cryptopals.FiniteEquivProductMarginal
open Cryptopals.Fault66CausalSummaryLaw
open Cryptopals.FiniteAdaptiveTranscriptEvent

private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

def blockEquiv : RawTable ≃ Block Raw 256 where
  toFun := blockOfTable
  invFun := List.Vector.get
  left_inv table := by
    funext index
    exact List.Vector.get_ofFn table index
  right_inv block := by
    change List.Vector.ofFn block.get = block
    exact List.Vector.ofFn_get block

def fillerEquiv (n : Nat) :
    List.Vector RawTable n ≃ List.Vector (Block Raw 256) n where
  toFun source := source.map blockOfTable
  invFun blocks := blocks.map (fun block => block.get)
  left_inv source := by
    apply List.Vector.ext
    intro index
    simp only [List.Vector.get_map]
    change (List.Vector.ofFn (source.get index)).get = source.get index
    funext slot
    exact List.Vector.get_ofFn (source.get index) slot
  right_inv blocks := by
    apply List.Vector.ext
    intro index
    simp only [List.Vector.get_map]
    change List.Vector.ofFn (blocks.get index).get = blocks.get index
    exact List.Vector.ofFn_get (blocks.get index)

private theorem full_tape_cap_bound : 256 ≤ 256 * requests := by
  unfold requests
  rw [Cryptopals.Fault66AdaptiveHazardBudget.allocated_trials_exact]
  decide

def fullSourceEquiv :
    (Tape Raw (256 * requests) × List.Vector RawTable requests) ≃
      (List.Vector RawTable requests × Tape Raw (256 * requests)) :=
  (Equiv.prodCongr (Equiv.refl _) (fillerEquiv requests)).trans
    ((boundedSequenceEquiv
      Cryptopals.Fault66DirectSampledTrace.good 256
      (256 * requests) requests full_tape_cap_bound).trans
        (Equiv.prodCongr (fillerEquiv requests).symm (Equiv.refl _)))

theorem full_source_tables_eq_spliced
    (rawTape : Tape Raw (256 * requests))
    (fillers : List.Vector RawTable requests) :
    (fullSourceEquiv (rawTape, fillers)).1.val =
      (run Cryptopals.Fault66DirectSampledTrace.good 256
        (256 * requests) full_tape_cap_bound rawTape
        (fillers.val.map blockOfTable)).1.map
          (fun block => block.get) := by
  rfl

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample

theorem raw_summary_eq_full_source_transcript
    (world : World) (full : List Bool)
    (rawTape : Tape Raw (256 * requests))
    (fillers : List.Vector RawTable requests) :
    rawSummary
      (Cryptopals.Fault66CausalRawRun.run world full requests []
        rawTape.val) =
    transcriptSummary world full
      (observedFromSequence (stopAtExhaustion world full) [] requests
        (fullSourceEquiv (rawTape, fillers)).1.val) := by
  rw [full_source_tables_eq_spliced]
  exact full_raw_tape_summary_eq_spliced_stopped world full rawTape fillers

theorem raw_summary_bad_event_fraction_eq_indexed
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable)
    (bad : CausalSummary → Prop) [DecidablePred bad] :
    (Fintype.card {source : Tape Raw (256 * requests) ×
      List.Vector RawTable requests //
      bad (rawSummary
        (Cryptopals.Fault66CausalRawRun.run world full requests []
          source.1.val))} : ℚ) /
        Fintype.card (Tape Raw (256 * requests) ×
          List.Vector RawTable requests) =
      (Fintype.card {source : Fin requests → RawTable //
        bad (transcriptSummary world full
          (observedFromOracle (stopAtExhaustion world full) source []
            requests))} : ℚ) /
        Fintype.card (Fin requests → RawTable) := by
  classical
  have rawToTables := event_fraction_eq fullSourceEquiv
    (fun source : Tape Raw (256 * requests) ×
      List.Vector RawTable requests =>
        rawSummary (Cryptopals.Fault66CausalRawRun.run
          world full requests [] source.1.val))
    (fun source : List.Vector RawTable requests =>
      transcriptSummary world full
        (observedFromSequence (stopAtExhaustion world full) []
          requests source.val))
    (fun source => raw_summary_eq_full_source_transcript
      world full source.1 source.2)
    bad
  exact rawToTables.trans
    (causal_summary_bad_event_fraction_eq world full fallback bad)

theorem raw_only_summary_bad_event_fraction_eq_indexed
    (world : World) (full : List Bool)
    (fallback : Nat → RawTable)
    (bad : CausalSummary → Prop) [DecidablePred bad] :
    (Fintype.card {rawTape : Tape Raw (256 * requests) //
      bad (rawSummary
        (Cryptopals.Fault66CausalRawRun.run world full requests []
          rawTape.val))} : ℚ) /
        Fintype.card (Tape Raw (256 * requests)) =
      (Fintype.card {source : Fin requests → RawTable //
        bad (transcriptSummary world full
          (observedFromOracle (stopAtExhaustion world full) source []
            requests))} : ℚ) /
        Fintype.card (Fin requests → RawTable) := by
  classical
  have pairToRaw := event_fraction_eq
    (Equiv.refl (Tape Raw (256 * requests) ×
      List.Vector RawTable requests))
    (fun source : Tape Raw (256 * requests) ×
      List.Vector RawTable requests =>
        rawSummary (Cryptopals.Fault66CausalRawRun.run
          world full requests [] source.1.val))
    (fun rawTape : Tape Raw (256 * requests) =>
      rawSummary (Cryptopals.Fault66CausalRawRun.run
        world full requests [] rawTape.val))
    (fun _ => rfl) bad
  exact pairToRaw.symm.trans
    (raw_summary_bad_event_fraction_eq_indexed world full fallback bad)

theorem uniform_full_source
    [Fintype (Tape Raw (256 * requests) ×
      List.Vector RawTable requests)]
    [Fintype (List.Vector RawTable requests ×
      Tape Raw (256 * requests))]
    [MeasurableSpace (Tape Raw (256 * requests) ×
      List.Vector RawTable requests)]
    [MeasurableSingletonClass (Tape Raw (256 * requests) ×
      List.Vector RawTable requests)]
    [MeasurableSpace (List.Vector RawTable requests ×
      Tape Raw (256 * requests))]
    [MeasurableSingletonClass (List.Vector RawTable requests ×
      Tape Raw (256 * requests))] :
    (ProbabilityTheory.uniformOn
      (Set.univ : Set (Tape Raw (256 * requests) ×
        List.Vector RawTable requests))).map fullSourceEquiv =
      ProbabilityTheory.uniformOn
        (Set.univ : Set (List.Vector RawTable requests ×
          Tape Raw (256 * requests))) := by
  exact Cryptopals.FiniteSourceEquivUniform.uniform_equiv fullSourceEquiv

end Cryptopals.Fault66FullRawSourceEquiv
