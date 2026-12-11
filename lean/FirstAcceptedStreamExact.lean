import FirstAcceptedStreamCoupling
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! Converse to the reserved-table stream construction: any concrete
sequential stream with a complete capped window has exactly the same first
accepted word as that window, with the exact consumed prefix and remainder. -/
namespace Cryptopals.FirstAcceptedStreamExact

open Cryptopals.Rsa39FirstPrimeLaw
open Cryptopals.FirstAcceptedStreamCoupling

theorem consume_full_table_some {Raw : Type*}
    (good : Raw → Bool) (table : List Raw) (output : Raw)
    (suffix : List Raw) (cap : Nat)
    (tableLength : table.length = cap)
    (found : firstGood good table = some output) :
    ∃ rejected unread,
      table = rejected ++ output :: unread ∧
      consume good cap (table ++ suffix) =
        (some output, unread ++ suffix, rejected.length + 1) ∧
      rejected.length + 1 ≤ cap := by
  obtain ⟨rejected, unread, tableEq, allRejected⟩ :=
    first_good_decompose good table output found
  have acceptedGood : good output = true :=
    firstGood_output_good good table output found
  have within : rejected.length + 1 ≤ cap := by
    have lengths := congrArg List.length tableEq
    simp only [List.length_append, List.length_cons] at lengths
    omega
  have result := consume_rejected_prefix good rejected output
    (unread ++ suffix) cap allRejected acceptedGood within
  refine ⟨rejected, unread, tableEq, ?_, within⟩
  simpa only [tableEq, List.append_assoc, List.cons_append] using result

theorem consume_window_none {Raw : Type*}
    (good : Raw → Bool) (stream : List Raw) (cap : Nat)
    (enough : cap ≤ stream.length)
    (noneFound : firstGood good (stream.take cap) = none) :
    consume good cap stream = (none, stream.drop cap, cap) := by
  have tableLength : (stream.take cap).length = cap := by
    simp [List.length_take, Nat.min_eq_left enough]
  have run := first_good_none_consumed good
    (stream.take cap) (stream.drop cap) cap tableLength noneFound
  simpa only [List.take_append_drop] using run

theorem consume_window_some {Raw : Type*}
    (good : Raw → Bool) (stream : List Raw) (cap : Nat)
    (enough : cap ≤ stream.length) (output : Raw)
    (found : firstGood good (stream.take cap) = some output) :
    ∃ rejected unread,
      stream.take cap = rejected ++ output :: unread ∧
      consume good cap stream =
        (some output, unread ++ stream.drop cap, rejected.length + 1) ∧
      rejected.length + 1 ≤ cap := by
  have tableLength : (stream.take cap).length = cap := by
    simp [List.length_take, Nat.min_eq_left enough]
  obtain ⟨rejected, unread, tableEq, run, bound⟩ :=
    consume_full_table_some good (stream.take cap) output
      (stream.drop cap) cap tableLength found
  refine ⟨rejected, unread, tableEq, ?_, bound⟩
  simpa only [List.take_append_drop] using run

theorem consume_window_first {Raw : Type*}
    (good : Raw → Bool) (stream : List Raw) (cap : Nat)
    (enough : cap ≤ stream.length) :
    (consume good cap stream).1 =
      firstGood good (stream.take cap) := by
  cases found : firstGood good (stream.take cap) with
  | none => rw [consume_window_none good stream cap enough found]
  | some output =>
      obtain ⟨_, _, _, run, _⟩ :=
        consume_window_some good stream cap enough output found
      rw [run]

end Cryptopals.FirstAcceptedStreamExact
