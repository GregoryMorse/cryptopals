import FirstAcceptedSpliceSequence
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! The table-vector source transformation has the same observed accepted
    words and the same original unread raw prefix as the sequential sampler.
    Unread synthetic filler remains only beyond that original prefix. -/
namespace Cryptopals.FirstAcceptedSpliceObserved

open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamWindows
open Cryptopals.FirstAcceptedStoppedSwap
open Cryptopals.FirstAcceptedVariableSplice
open Cryptopals.FirstAcceptedSpliceSequence
open Cryptopals.Rsa39FirstPrimeLaw

theorem consume_append_of_enough {Raw : Type*} (good : Raw → Bool)
    (cap : Nat) (raw extra : List Raw) (enough : cap ≤ raw.length) :
    consume good cap (raw ++ extra) =
      ((consume good cap raw).1,
        (consume good cap raw).2.1 ++ extra,
        (consume good cap raw).2.2) := by
  induction cap generalizing raw with
  | zero => simp [consume]
  | succ previous ih =>
      cases raw with
      | nil => simp at enough
      | cons word rest =>
          have restEnough : previous ≤ rest.length := by
            simp only [List.length_cons] at enough
            omega
          cases accepted : good word with
          | true => simp [consume, accepted]
          | false =>
              have tail := ih rest restEnough
              simp [consume, accepted, tail]

theorem stopped_cost_append_of_enough {Raw : Type*} (good : Raw → Bool)
    (cap : Nat) (raw extra : List Raw) (enough : cap ≤ raw.length) :
    stoppedCost good cap (raw ++ extra) =
      stoppedCost good cap raw := by
  have h := consume_append_of_enough good cap raw extra enough
  have projected := congrArg
    (fun x : Option Raw × List Raw × Nat => x.2.2) h
  simpa only [stoppedCost] using projected

theorem splice_observes_raw_prefix {Raw : Type*} (good : Raw → Bool)
    (cap : Nat) (raw extra filler : List Raw)
    (enough : cap ≤ raw.length) :
    firstGood good (splice good cap (raw ++ extra) filler).1 =
        (consume good cap raw).1 ∧
      (splice good cap (raw ++ extra) filler).2 =
        (consume good cap raw).2.1 ++
          (extra ++ filler.drop (cap - stoppedCost good cap raw)) := by
  have extended := consume_append_of_enough good cap raw extra enough
  have stable := stopped_cost_append_of_enough good cap raw extra enough
  constructor
  · rw [splice_first_good good cap (raw ++ extra) filler
      (by simp only [List.length_append]; omega)]
    have projected := congrArg
      (fun x : Option Raw × List Raw × Nat => x.1) extended
    simpa using projected
  · rw [splice_residual, extended, stable]
    simp only [List.append_assoc]

def consumeAll {Raw : Type*} (good : Raw → Bool) (cap : Nat) :
    Nat → List Raw → List (Option Raw) × List Raw
  | 0, raw => ([], raw)
  | n + 1, raw =>
      let first := consume good cap raw
      let later := consumeAll good cap n first.2.1
      (first.1 :: later.1, later.2)

theorem consume_all_length {Raw : Type*} (good : Raw → Bool)
    (cap n : Nat) (raw : List Raw) :
    (consumeAll good cap n raw).1.length = n := by
  induction n generalizing raw with
  | zero => rfl
  | succ previous ih =>
      simp only [consumeAll]
      exact congrArg Nat.succ (ih (consume good cap raw).2.1)

theorem splice_sequence_observes_raw {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength)
    (raw extra : List Raw) (tape : Tape Raw tapeLength)
    (tapeEq : tape.val = raw ++ extra)
    (fillers : List (Block Raw cap))
    (enough : cap * fillers.length ≤ raw.length) :
    (run good cap tapeLength capBound tape fillers).1.map
        (fun table => firstGood good table.val) =
          (consumeAll good cap fillers.length raw).1 ∧
      ∃ remainingExtra,
        (run good cap tapeLength capBound tape fillers).2.val =
          (consumeAll good cap fillers.length raw).2 ++ remainingExtra := by
  induction fillers generalizing raw extra tape with
  | nil =>
      simp only [run, List.map_nil]
      exact ⟨rfl, ⟨extra, tapeEq⟩⟩
  | cons filler rest ih =>
      have enoughFirst : cap ≤ raw.length := by
        simp only [List.length_cons] at enough
        rw [Nat.mul_succ] at enough
        omega
      let first := consume good cap raw
      let result := stepEquiv good cap tapeLength capBound (tape, filler)
      have tableEq : firstGood good result.1.val = first.1 := by
        have h := (splice_observes_raw_prefix good cap raw extra
          filler.val enoughFirst).1
        change firstGood good (splice good cap tape.val filler.val).1 =
          first.1
        rw [tapeEq]
        exact h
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
      obtain ⟨tailOutputs, futureExtra, tailTape⟩ :=
        ih first.2.1 (extra ++ filler.val.drop
          (cap - stoppedCost good cap raw)) result.2 nextEq
          enoughTail
      change
        (result.1 :: (run good cap tapeLength capBound
          result.2 rest).1).map (fun table => firstGood good table.val) =
          first.1 :: (consumeAll good cap rest.length first.2.1).1 ∧
        ∃ remainingExtra,
          (run good cap tapeLength capBound result.2 rest).2.val =
            (consumeAll good cap rest.length first.2.1).2 ++
              remainingExtra
      exact ⟨by simp [tableEq, tailOutputs],
        ⟨futureExtra, tailTape⟩⟩

end Cryptopals.FirstAcceptedSpliceObserved
