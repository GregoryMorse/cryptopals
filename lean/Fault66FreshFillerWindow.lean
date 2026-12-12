import FirstAcceptedFreshFiller
import Fault66NativeRawStreamWindow
import Mathlib.Data.Fin.Tuple.Take

set_option autoImplicit false
set_option Elab.async false

/-! Replace the unread suffix of one Challenge 66 raw window by independent
    filler. The selected scalar and sampler-abort branch stay exactly equal
    to the host's lazy sequential consume call. -/
namespace Cryptopals.Fault66FreshFillerWindow

open Cryptopals.FirstAcceptedFreshFiller
open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66NativeRawStreamWindow

private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw

private theorem filler_length (table : RawTable) :
    (List.ofFn table).length = 256 := List.length_ofFn

def freshFilledTable (stream : List Raw) (enough : 256 ≤ stream.length)
    (filler : RawTable) : RawTable :=
  Fin.take 256
    (by rw [filled_window_length good 256 stream (List.ofFn filler)
      enough (Nat.le_of_eq (filler_length filler).symm)])
    (filledWindow good 256 stream (List.ofFn filler)).get

theorem fresh_filled_table_as_list
    (stream : List Raw) (enough : 256 ≤ stream.length)
    (filler : RawTable) :
    List.ofFn (freshFilledTable stream enough filler) =
      filledWindow good 256 stream (List.ofFn filler) := by
  unfold freshFilledTable
  have lengthEq := filled_window_length good 256 stream
    (List.ofFn filler) enough (Nat.le_of_eq (filler_length filler).symm)
  have lengthBound : 256 ≤
      (filledWindow good 256 stream (List.ofFn filler)).length := by
    omega
  rw [Fin.ofFn_take_get]
  exact List.take_of_length_le (Nat.le_of_eq lengthEq)

theorem fresh_filled_chosen_raw_eq_consume
    (stream : List Raw) (enough : 256 ≤ stream.length)
    (filler : RawTable) :
    chosenRaw (freshFilledTable stream enough filler) =
      (consume good 256 stream).1 := by
  simpa only [chosenRaw, fresh_filled_table_as_list] using
    filled_window_first_good good 256 stream (List.ofFn filler) enough

theorem fresh_filled_scalar_matches_host
    (stream : List Raw) (enough : 256 ≤ stream.length)
    (filler : RawTable) (output : Raw)
    (accepted : (consume good 256 stream).1 = some output) :
    (sampledKey (freshFilledTable stream enough filler)).val + 1 =
      output.val + 1 := by
  exact sampled_scalar_matches_first_good _ output
    ((fresh_filled_chosen_raw_eq_consume stream enough filler).trans accepted)

theorem fresh_filled_key_eq_lookahead
    (stream : List Raw) (enough : 256 ≤ stream.length)
    (filler : RawTable) :
    sampledKey (freshFilledTable stream enough filler) =
      sampledKey (rawWindow stream enough) := by
  have same : chosenRaw (freshFilledTable stream enough filler) =
      chosenRaw (rawWindow stream enough) :=
    (fresh_filled_chosen_raw_eq_consume stream enough filler).trans
      (chosen_raw_matches_stream stream enough).symm
  cases found : chosenRaw (rawWindow stream enough) with
  | none =>
      have filledNone : chosenRaw (freshFilledTable stream enough filler) =
          none := same.trans found
      unfold sampledKey
      simp [filledNone, found]
  | some output =>
      have filledSome : chosenRaw (freshFilledTable stream enough filler) =
          some output := same.trans found
      apply Fin.ext
      exact (sampled_key_matches_first_good _ output filledSome).trans
        (sampled_key_matches_first_good _ output found).symm

end Cryptopals.Fault66FreshFillerWindow
