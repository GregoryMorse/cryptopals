import FirstAcceptedStreamWindows
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! A capped first-accepted request observes only the raw words it actually
    consumes. Its unread table suffix can be filled from a separate source
    without changing the selected word or exhaustion event. -/
namespace Cryptopals.FirstAcceptedFreshFiller

open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamWindows
open Cryptopals.Rsa39FirstPrimeLaw

def filledWindow {Raw : Type*} (good : Raw → Bool) (cap : Nat)
    (stream filler : List Raw) : List Raw :=
  stream.take (consume good cap stream).2.2 ++
    filler.take (cap - (consume good cap stream).2.2)

theorem filled_window_length {Raw : Type*} (good : Raw → Bool)
    (cap : Nat) (stream filler : List Raw)
    (enoughStream : cap ≤ stream.length)
    (enoughFiller : cap ≤ filler.length) :
    (filledWindow good cap stream filler).length = cap := by
  have costBound := consume_cost_le_cap good cap stream
  have streamPrefix :
      (stream.take (consume good cap stream).2.2).length =
        (consume good cap stream).2.2 := by
    simp [List.length_take, Nat.min_eq_left (costBound.trans enoughStream)]
  have fillerPrefix :
      (filler.take (cap - (consume good cap stream).2.2)).length =
        cap - (consume good cap stream).2.2 := by
    simp [List.length_take]
    omega
  simp [filledWindow, streamPrefix, fillerPrefix]
  omega

theorem filled_window_first_good {Raw : Type*} (good : Raw → Bool)
    (cap : Nat) (stream filler : List Raw)
    (enough : cap ≤ stream.length) :
    firstGood good (filledWindow good cap stream filler) =
      (consume good cap stream).1 := by
  induction cap generalizing stream with
  | zero => simp [filledWindow, consume, firstGood]
  | succ previous ih =>
      cases stream with
      | nil => simp at enough
      | cons word rest =>
          have restEnough : previous ≤ rest.length := by
            simp only [List.length_cons] at enough
            omega
          cases accepted : good word with
          | true => simp [filledWindow, consume, accepted, firstGood]
          | false =>
              have tail := ih rest restEnough
              simpa [filledWindow, consume, accepted, firstGood,
                List.take_succ_cons, Nat.succ_sub_succ_eq_sub] using tail

end Cryptopals.FirstAcceptedFreshFiller
