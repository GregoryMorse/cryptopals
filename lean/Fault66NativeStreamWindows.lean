import FirstAcceptedStreamWindows
import Fault66NativeRawStreamWindow
import Mathlib.Data.Fin.Tuple.Take

set_option autoImplicit false
set_option Elab.async false

/-! Every completed sequence of Challenge 66 bounded scalar draws from one
sequential raw stream determines exactly one full reserved table per reached
request. The table-model selections and scalar labels agree with that stream. -/
namespace Cryptopals.Fault66NativeStreamWindows

open Cryptopals.Rsa39FirstPrimeLaw
open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamWindows
open Cryptopals.Fault66DirectSampledTrace

private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw

def tableOfList (table : List Raw) (full : table.length = 256) :
    RawTable :=
  Fin.take 256 (Nat.le_of_eq full.symm) table.get

theorem table_of_list_roundtrip (table : List Raw)
    (full : table.length = 256) :
    List.ofFn (tableOfList table full) = table := by
  rw [tableOfList, Fin.ofFn_take_get]
  simp [full]

private theorem full_windows_to_tables
    {windows : List (List Raw)} {outputs : List Raw}
    (found : List.Forall₂
      (fun table output =>
        table.length = 256 ∧ firstGood good table = some output)
      windows outputs) :
    ∃ tables : List RawTable,
      tables.length = windows.length ∧
      List.Forall₂
        (fun table output => chosenRaw table = some output)
        tables outputs := by
  induction found with
  | nil => exact ⟨[], rfl, .nil⟩
  | @cons table output windows outputs pair rest ih =>
      obtain ⟨tables, length, selections⟩ := ih
      let converted := tableOfList table pair.1
      have selected : chosenRaw converted = some output := by
        simpa only [chosenRaw, converted,
          table_of_list_roundtrip] using pair.2
      exact ⟨converted :: tables, by simp [length],
        .cons selected selections⟩

private theorem scalar_outputs_match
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

theorem successful_native_stream_has_reserved_tables
    (requests : Nat) (stream outputs suffix : List Raw)
    (cost : Nat)
    (enough : 256 * requests ≤ stream.length)
    (run : consumeMany good 256 requests stream =
      some (outputs, suffix, cost)) :
    ∃ tables : List RawTable,
      tables.length = requests ∧
      List.Forall₂
        (fun table output => chosenRaw table = some output)
        tables outputs ∧
      tables.map (fun table => (sampledKey table).val + 1) =
        outputs.map (fun raw => raw.val + 1) ∧
      cost ≤ 256 * requests := by
  obtain ⟨windows, windowLength, found, costBound⟩ :=
    successful_stream_has_full_windows good 256 requests
      stream outputs suffix cost enough run
  obtain ⟨tables, tableLength, selected⟩ :=
    full_windows_to_tables found
  exact ⟨tables, tableLength.trans windowLength, selected,
    scalar_outputs_match selected, costBound⟩

theorem failed_native_stream_reaches_exhausted_table
    (requests : Nat) (stream : List Raw)
    (enough : 256 * requests ≤ stream.length)
    (failed : consumeMany good 256 requests stream = none) :
    ∃ (succeeded : Nat) (tables : List RawTable)
      (outputs beforeAbort afterAbort : List Raw) (cost : Nat),
      ∃ full : 256 ≤ beforeAbort.length,
        succeeded < requests ∧
        tables.length = succeeded ∧
        List.Forall₂
          (fun table output => chosenRaw table = some output)
          tables outputs ∧
        consumeMany good 256 succeeded stream =
          some (outputs, beforeAbort, cost) ∧
        chosenRaw (Cryptopals.Fault66NativeRawStreamWindow.rawWindow
          beforeAbort full) = none ∧
        consume good 256 beforeAbort =
          (none, afterAbort, 256) ∧
        afterAbort = beforeAbort.drop 256 ∧
        cost + 256 ≤ 256 * requests := by
  obtain ⟨succeeded, outputs, beforeAbort, afterAbort,
    cost, short, prefixRun, full, noneFound, abort, afterEq,
    budget⟩ := failed_stream_reaches_exhausted_window good 256
      requests stream enough failed
  have prefixEnough : 256 * succeeded ≤ stream.length := by
    have ordered : 256 * succeeded ≤ 256 * requests :=
      Nat.mul_le_mul_left 256 (Nat.le_of_lt short)
    exact ordered.trans enough
  obtain ⟨tables, tableLength, selected, _, _⟩ :=
    successful_native_stream_has_reserved_tables succeeded
      stream outputs beforeAbort cost prefixEnough prefixRun
  have noRaw : chosenRaw
      (Cryptopals.Fault66NativeRawStreamWindow.rawWindow
        beforeAbort full) = none := by
    simpa only [chosenRaw,
      Cryptopals.Fault66NativeRawStreamWindow.raw_window_as_list]
      using noneFound
  exact ⟨succeeded, tables, outputs, beforeAbort,
    afterAbort, cost, full, short, tableLength, selected,
    prefixRun, noRaw, abort, afterEq, budget⟩

end Cryptopals.Fault66NativeStreamWindows
