import FirstAcceptedStreamExact
import Fault66DirectSampledTrace
import Mathlib.Data.Fin.Tuple.Take

set_option autoImplicit false
set_option Elab.async false

/-! Map any sequential raw-word stream with at least one full 256-word
candidate window to the reserved-table representation. Success, the selected
scalar, unread remainder and exhaustion agree exactly for this one request. -/
namespace Cryptopals.Fault66NativeRawStreamWindow

open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamExact
open Cryptopals.Fault66DirectSampledTrace

private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw

def rawWindow (stream : List Raw) (enough : 256 ≤ stream.length) :
    RawTable :=
  Fin.take 256 enough stream.get

theorem raw_window_as_list (stream : List Raw)
    (enough : 256 ≤ stream.length) :
    List.ofFn (rawWindow stream enough) = stream.take 256 := by
  exact Fin.ofFn_take_get stream enough

theorem chosen_raw_matches_stream (stream : List Raw)
    (enough : 256 ≤ stream.length) :
    chosenRaw (rawWindow stream enough) =
      (consume good 256 stream).1 := by
  simpa only [chosenRaw, raw_window_as_list] using
    (consume_window_first good stream 256 enough).symm

theorem accepted_stream_scalar_and_remainder
    (stream : List Raw) (enough : 256 ≤ stream.length)
    (output : Raw)
    (accepted : chosenRaw (rawWindow stream enough) = some output) :
    ∃ rejected unread,
      stream.take 256 = rejected ++ output :: unread ∧
      consume good 256 stream =
        (some output, unread ++ stream.drop 256, rejected.length + 1) ∧
      rejected.length + 1 ≤ 256 ∧
      (sampledKey (rawWindow stream enough)).val + 1 = output.val + 1 := by
  have found : Cryptopals.Rsa39FirstPrimeLaw.firstGood good
      (stream.take 256) = some output := by
    simpa only [chosenRaw, raw_window_as_list] using accepted
  obtain ⟨rejected, unread, tableEq, run, bound⟩ :=
    consume_window_some good stream 256 enough output found
  exact ⟨rejected, unread, tableEq, run, bound,
    sampled_scalar_matches_first_good (rawWindow stream enough)
      output accepted⟩

theorem exhausted_stream_full_window
    (stream : List Raw) (enough : 256 ≤ stream.length)
    (exhausted : chosenRaw (rawWindow stream enough) = none) :
    consume good 256 stream = (none, stream.drop 256, 256) := by
  have noneFound : Cryptopals.Rsa39FirstPrimeLaw.firstGood good
      (stream.take 256) = none := by
    simpa only [chosenRaw, raw_window_as_list] using exhausted
  exact consume_window_none good stream 256 enough noneFound

end Cryptopals.Fault66NativeRawStreamWindow
