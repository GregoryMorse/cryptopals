import FirstAcceptedStreamCoupling
import Fault66DirectSampledTrace
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Deterministic coupling between Challenge 66's reserved 256-word tables
and a sequential on-demand raw-word stream on successful sampled slots. This
does not identify the native OS source law or the full host observation loop. -/
namespace Cryptopals.Fault66SequentialRawCoupling

open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.Fault66DirectSampledTrace

private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw

theorem first_accepted_scalar_on_stream (table : RawTable) (raw : Raw)
    (found : chosenRaw table = some raw) (suffix : List Raw) :
    ∃ used unread,
      List.ofFn table = used ++ unread ∧
      used.length ≤ 256 ∧
      consume good 256 (used ++ suffix) =
        (some raw, suffix, used.length) ∧
      (sampledKey table).val + 1 = raw.val + 1 := by
  obtain ⟨used, unread, split, bound, run⟩ :=
    first_good_table_consumed good (List.ofFn table) raw suffix 256
      (by exact List.length_ofFn) (by simpa only [chosenRaw] using found)
  exact ⟨used, unread, split, bound, run,
    sampled_scalar_matches_first_good table raw found⟩

theorem exhausted_slot_on_stream (table : RawTable)
    (noneFound : chosenRaw table = none) (suffix : List Raw) :
    consume good 256 (List.ofFn table ++ suffix) =
      (none, suffix, 256) :=
  first_good_none_consumed good (List.ofFn table) suffix 256
    (by exact List.length_ofFn)
    (by simpa only [chosenRaw] using noneFound)

theorem sampled_scalars_match_outputs
    {tables : List RawTable} {outputs : List Raw}
    (found : List.Forall₂
      (fun table output => chosenRaw table = some output)
      tables outputs) :
    tables.map (fun table => (sampledKey table).val + 1) =
      outputs.map (fun raw => raw.val + 1) := by
  induction found with
  | nil => rfl
  | @cons table output tables outputs pair rest ih =>
      simp [sampled_scalar_matches_first_good table output pair, ih]

/-- A finite sequence of reached successful table slots has an on-demand
sequential stream of precisely the consumed prefixes. Every unread reserved
suffix is omitted, and the scalar sequence agrees with the table model. -/
theorem successful_slots_on_sequential_stream
    {tables : List RawTable} {outputs : List Raw}
    (found : List.Forall₂
      (fun table output => chosenRaw table = some output)
      tables outputs)
    (suffix : List Raw) :
    ∃ usedSegments : List (List Raw),
      usedSegments.length = tables.length ∧
      List.Forall₂
        (fun table used =>
          ∃ unread, table = used ++ unread ∧ used.length ≤ 256)
        (tables.map List.ofFn) usedSegments ∧
      consumeMany good 256 (tables.length)
        (usedSegments.flatten ++ suffix) =
          some (outputs, suffix, (usedSegments.map List.length).sum) ∧
      tables.map (fun table => (sampledKey table).val + 1) =
        outputs.map (fun raw => raw.val + 1) := by
  have admitted : List.Forall₂
      (fun table output =>
        table.length = 256 ∧
          Cryptopals.Rsa39FirstPrimeLaw.firstGood good table = some output)
      (tables.map List.ofFn) outputs := by
    induction found with
    | nil => exact .nil
    | @cons table output tables outputs pair rest ih =>
        exact .cons ⟨by exact List.length_ofFn,
          by simpa only [chosenRaw] using pair⟩ ih
  obtain ⟨used, usedLength, split, run⟩ :=
    successful_tables_stream good 256 admitted suffix
  refine ⟨used, ?_, split, ?_, sampled_scalars_match_outputs found⟩
  · simpa using usedLength
  · simpa using run

theorem successful_slots_then_reached_abort
    {tables : List RawTable} {outputs : List Raw}
    (found : List.Forall₂
      (fun table output => chosenRaw table = some output)
      tables outputs)
    (exhausted : RawTable) (noneFound : chosenRaw exhausted = none)
    (suffix : List Raw) :
    ∃ usedSegments : List (List Raw),
      usedSegments.length = tables.length ∧
      List.Forall₂
        (fun table used =>
          ∃ unread, table = used ++ unread ∧ used.length ≤ 256)
        (tables.map List.ofFn) usedSegments ∧
      consumeMany good 256 (tables.length + 1)
        (usedSegments.flatten ++ List.ofFn exhausted ++ suffix) = none ∧
      consume good 256 (List.ofFn exhausted ++ suffix) =
        (none, suffix, 256) := by
  have admitted : List.Forall₂
      (fun table output =>
        table.length = 256 ∧
          Cryptopals.Rsa39FirstPrimeLaw.firstGood good table = some output)
      (tables.map List.ofFn) outputs := by
    induction found with
    | nil => exact .nil
    | @cons table output tables outputs pair rest ih =>
        exact .cons ⟨by exact List.length_ofFn,
          by simpa only [chosenRaw] using pair⟩ ih
  obtain ⟨used, usedLength, split, abortRun, exhaustedRun⟩ :=
    successful_tables_then_exhaustion good 256 admitted
      (List.ofFn exhausted) suffix (by exact List.length_ofFn)
      (by simpa only [chosenRaw] using noneFound)
  refine ⟨used, ?_, split, ?_, exhaustedRun⟩
  · simpa only [List.length_map] using usedLength
  · simpa only [List.length_map] using abortRun

end Cryptopals.Fault66SequentialRawCoupling
