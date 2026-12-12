import FirstAcceptedSpliceObserved
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! The global stopped-splice sequence has exactly the same *full filled
    tables* as a lazy sequential sampler given one fresh filler per request.
    Synthetic leftovers carried after the original raw prefix cannot affect
    any table reached within the preallocated raw-word budget. -/
namespace Cryptopals.FirstAcceptedSpliceTableAgreement

open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamWindows
open Cryptopals.FirstAcceptedStoppedSwap
open Cryptopals.FirstAcceptedVariableSplice
open Cryptopals.FirstAcceptedSpliceSequence
open Cryptopals.FirstAcceptedSpliceObserved

theorem splice_table_append_eq {Raw : Type*} (good : Raw → Bool)
    (cap : Nat) (raw extra filler : List Raw)
    (enough : cap ≤ raw.length) :
    (splice good cap (raw ++ extra) filler).1 =
      (splice good cap raw filler).1 := by
  have stable := stopped_cost_append_of_enough good cap raw extra enough
  have costBound : stoppedCost good cap raw ≤ raw.length :=
    (consume_cost_le_cap good cap raw).trans enough
  simp only [splice, stable]
  rw [List.take_append_of_le_length costBound]

def rawFilledTables {Raw : Type*} (good : Raw → Bool) (cap : Nat) :
    List Raw → List (Block Raw cap) → List (List Raw)
  | _, [] => []
  | raw, filler :: fillers =>
      (splice good cap raw filler.val).1 ::
        rawFilledTables good cap (consume good cap raw).2.1 fillers

theorem sequence_tables_eq_raw_filled {Raw : Type*}
    (good : Raw → Bool) (cap tapeLength : Nat)
    (capBound : cap ≤ tapeLength)
    (raw extra : List Raw) (tape : Tape Raw tapeLength)
    (tapeEq : tape.val = raw ++ extra)
    (fillers : List (Block Raw cap))
    (enough : cap * fillers.length ≤ raw.length) :
    (run good cap tapeLength capBound tape fillers).1.map Subtype.val =
      rawFilledTables good cap raw fillers := by
  induction fillers generalizing raw extra tape with
  | nil => rfl
  | cons filler rest ih =>
      have enoughFirst : cap ≤ raw.length := by
        simp only [List.length_cons] at enough
        rw [Nat.mul_succ] at enough
        omega
      let first := consume good cap raw
      let result := stepEquiv good cap tapeLength capBound (tape, filler)
      have tableEq : result.1.val = (splice good cap raw filler.val).1 := by
        change (splice good cap tape.val filler.val).1 =
          (splice good cap raw filler.val).1
        rw [tapeEq]
        exact splice_table_append_eq good cap raw extra filler.val enoughFirst
      have nextEq : result.2.val = first.2.1 ++
          (extra ++ filler.val.drop
            (cap - stoppedCost good cap raw)) := by
        have h := (splice_observes_raw_prefix good cap raw extra
          filler.val enoughFirst).2
        change (splice good cap tape.val filler.val).2 =
          first.2.1 ++
            (extra ++ filler.val.drop
              (cap - stoppedCost good cap raw))
        rw [tapeEq]
        exact h
      have remainingLength : first.2.1.length + first.2.2 = raw.length :=
        consume_length_conservation good cap raw
      have costBound : first.2.2 ≤ cap := consume_cost_le_cap good cap raw
      have enoughTail : cap * rest.length ≤ first.2.1.length := by
        simp only [List.length_cons] at enough
        rw [Nat.mul_succ] at enough
        omega
      have tail := ih first.2.1
        (extra ++ filler.val.drop (cap - stoppedCost good cap raw))
        result.2 nextEq enoughTail
      change result.1.val ::
        (run good cap tapeLength capBound result.2 rest).1.map
          Subtype.val =
        (splice good cap raw filler.val).1 ::
          rawFilledTables good cap first.2.1 rest
      exact congrArg₂ List.cons tableEq tail

end Cryptopals.FirstAcceptedSpliceTableAgreement
