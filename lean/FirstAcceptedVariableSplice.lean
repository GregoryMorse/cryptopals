import FirstAcceptedStoppedSwap
import FiniteSourceEquivUniform
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! A variable-length sequential tape and one independent cap-sized filler
    block can be spliced at the first-accepted stopping point. The output is a
    cap-sized table followed by a tape of the original length. Unlike the
    literal lookahead window, the table is a bijective coordinate change of
    independent raw coordinates and does not overlap the next tape. -/
namespace Cryptopals.FirstAcceptedVariableSplice

open Cryptopals.FirstAcceptedStoppedSwap
open Cryptopals.FirstAcceptedStreamWindows
open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedFreshFiller
open Cryptopals.Rsa39FirstPrimeLaw

def splice {Raw : Type*} (good : Raw → Bool) (cap : Nat)
    (stream filler : List Raw) : List Raw × List Raw :=
  let cost := stoppedCost good cap stream
  (stream.take cost ++ filler.take (cap - cost),
    stream.drop cost ++ filler.drop (cap - cost))

def unsplice {Raw : Type*} (good : Raw → Bool) (cap tapeLength : Nat)
    (table tail : List Raw) : List Raw × List Raw :=
  let cost := stoppedCost good cap table
  (table.take cost ++ tail.take (tapeLength - cost),
    table.drop cost ++ tail.drop (tapeLength - cost))

theorem consume_remaining_eq_drop {Raw : Type*} (good : Raw → Bool)
    (cap : Nat) (stream : List Raw) :
    (consume good cap stream).2.1 =
      stream.drop (stoppedCost good cap stream) := by
  induction cap generalizing stream with
  | zero => simp [stoppedCost, consume]
  | succ previous ih =>
      cases stream with
      | nil => simp [stoppedCost, consume]
      | cons word rest =>
          cases accepted : good word with
          | true => simp [stoppedCost, consume, accepted]
          | false =>
              simpa [stoppedCost, consume, accepted,
                List.drop_succ_cons] using ih rest

theorem splice_first_good {Raw : Type*} (good : Raw → Bool)
    (cap : Nat) (stream filler : List Raw)
    (enough : cap ≤ stream.length) :
    firstGood good (splice good cap stream filler).1 =
      (consume good cap stream).1 := by
  simpa only [splice, filledWindow, stoppedCost] using
    filled_window_first_good good cap stream filler enough

theorem splice_residual {Raw : Type*} (good : Raw → Bool)
    (cap : Nat) (stream filler : List Raw) :
    (splice good cap stream filler).2 =
      (consume good cap stream).2.1 ++
        filler.drop (cap - stoppedCost good cap stream) := by
  rw [consume_remaining_eq_drop good cap stream]
  rfl

private theorem split_take_drop {Raw : Type*} (xs ys : List Raw) (k : Nat)
    (bound : k ≤ xs.length) :
    (xs.take k ++ ys).take k = xs.take k ∧
      (xs.take k ++ ys).drop k = ys := by
  have lengthEq : (xs.take k).length = k := by
    simp [List.length_take, Nat.min_eq_left bound]
  constructor
  · calc
      (xs.take k ++ ys).take k =
          (xs.take k ++ ys).take (xs.take k).length := by rw [lengthEq]
      _ = xs.take k := List.take_append_length
  · calc
      (xs.take k ++ ys).drop k =
          (xs.take k ++ ys).drop (xs.take k).length := by rw [lengthEq]
      _ = ys := List.drop_append_length

theorem splice_lengths {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (stream filler : List Raw)
    (streamLength : stream.length = tapeLength)
    (fillerLength : filler.length = cap)
    (capBound : cap ≤ tapeLength) :
    (splice good cap stream filler).1.length = cap ∧
      (splice good cap stream filler).2.length = tapeLength := by
  have costBound : stoppedCost good cap stream ≤ cap :=
    consume_cost_le_cap good cap stream
  have costTape : stoppedCost good cap stream ≤ tapeLength :=
    costBound.trans capBound
  simp only [splice, List.length_append]
  simp [List.length_take, List.length_drop, streamLength,
    fillerLength, Nat.min_eq_left costTape]
  omega

theorem splice_cost_stable {Raw : Type*} (good : Raw → Bool)
    (cap : Nat) (stream filler : List Raw)
    (enough : cap ≤ stream.length) :
    stoppedCost good cap (splice good cap stream filler).1 =
      stoppedCost good cap stream := by
  exact stopped_cost_prefix_stable good cap stream
    (filler.take (cap - stoppedCost good cap stream)) enough

theorem unsplice_lengths {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (table tail : List Raw)
    (tableLength : table.length = cap)
    (tailLength : tail.length = tapeLength)
    (capBound : cap ≤ tapeLength) :
    (unsplice good cap tapeLength table tail).1.length = tapeLength ∧
      (unsplice good cap tapeLength table tail).2.length = cap := by
  have costBound : stoppedCost good cap table ≤ cap :=
    consume_cost_le_cap good cap table
  have costTape : stoppedCost good cap table ≤ tapeLength :=
    costBound.trans capBound
  simp only [unsplice, List.length_append]
  simp [List.length_take, List.length_drop, tableLength,
    tailLength, Nat.min_eq_left costBound]
  omega

theorem unsplice_splice {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (stream filler : List Raw)
    (streamLength : stream.length = tapeLength)
    (fillerLength : filler.length = cap)
    (capBound : cap ≤ tapeLength) :
    unsplice good cap tapeLength
      (splice good cap stream filler).1
      (splice good cap stream filler).2 =
        (stream, filler) := by
  let cost := stoppedCost good cap stream
  have costBound : cost ≤ cap := consume_cost_le_cap good cap stream
  have costTape : cost ≤ stream.length := by omega
  have fillerBound : cap - cost ≤ filler.length := by omega
  have streamSplit := split_take_drop stream
    (filler.take (cap - cost)) cost costTape
  have tailTake :
      (stream.drop cost ++ filler.drop (cap - cost)).take
        (tapeLength - cost) = stream.drop cost := by
    have lengthEq : (stream.drop cost).length = tapeLength - cost := by
      simp [List.length_drop, streamLength]
    rw [← lengthEq]
    exact List.take_append_length
  have tailDrop :
      (stream.drop cost ++ filler.drop (cap - cost)).drop
        (tapeLength - cost) = filler.drop (cap - cost) := by
    have lengthEq : (stream.drop cost).length = tapeLength - cost := by
      simp [List.length_drop, streamLength]
    rw [← lengthEq]
    exact List.drop_append_length
  have stable := splice_cost_stable good cap stream filler (by omega)
  simp only [splice] at stable ⊢
  simp only [unsplice]
  rw [stable]
  change
    ((stream.take cost ++ filler.take (cap - cost)).take cost ++
        (stream.drop cost ++ filler.drop (cap - cost)).take
          (tapeLength - cost),
      (stream.take cost ++ filler.take (cap - cost)).drop cost ++
        (stream.drop cost ++ filler.drop (cap - cost)).drop
          (tapeLength - cost)) = (stream, filler)
  rw [streamSplit.1, streamSplit.2, tailTake, tailDrop]
  simp only [List.take_append_drop]

theorem splice_unsplice {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (table tail : List Raw)
    (tableLength : table.length = cap)
    (tailLength : tail.length = tapeLength)
    (capBound : cap ≤ tapeLength) :
    splice good cap
      (unsplice good cap tapeLength table tail).1
      (unsplice good cap tapeLength table tail).2 =
        (table, tail) := by
  let cost := stoppedCost good cap table
  have costBound : cost ≤ cap := consume_cost_le_cap good cap table
  have costTable : cost ≤ table.length := by omega
  have costTail : tapeLength - cost ≤ tail.length := by omega
  have stable : stoppedCost good cap
      (table.take cost ++ tail.take (tapeLength - cost)) = cost := by
    exact stopped_cost_prefix_stable good cap table
      (tail.take (tapeLength - cost)) (by omega)
  have tableSplit := split_take_drop table
    (tail.take (tapeLength - cost)) cost costTable
  have otherBound : cap - cost ≤ (table.drop cost).length := by
    simp [List.length_drop, tableLength]
  have fillerSplit := split_take_drop table
    (tail.drop (tapeLength - cost)) (cap - cost) (by omega)
  simp only [unsplice, splice]
  rw [stable]
  change
    ((table.take cost ++ tail.take (tapeLength - cost)).take cost ++
        (table.drop cost ++ tail.drop (tapeLength - cost)).take
          (cap - cost),
      (table.take cost ++ tail.take (tapeLength - cost)).drop cost ++
        (table.drop cost ++ tail.drop (tapeLength - cost)).drop
          (cap - cost)) = (table, tail)
  rw [tableSplit.1, tableSplit.2]
  have tableDropLength : (table.drop cost).length = cap - cost := by
    simp [List.length_drop, tableLength]
  rw [← tableDropLength, List.take_append_length,
    List.drop_append_length]
  simp only [List.take_append_drop]

abbrev SourcePair (Raw : Type*) (cap tapeLength : Nat) :=
  {pair : List Raw × List Raw //
    pair.1.length = tapeLength ∧ pair.2.length = cap}

abbrev TablePair (Raw : Type*) (cap tapeLength : Nat) :=
  {pair : List Raw × List Raw //
    pair.1.length = cap ∧ pair.2.length = tapeLength}

def spliceEquiv {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength) :
    SourcePair Raw cap tapeLength ≃ TablePair Raw cap tapeLength where
  toFun pair :=
    ⟨splice good cap pair.val.1 pair.val.2,
      splice_lengths good cap tapeLength pair.val.1 pair.val.2
        pair.property.1 pair.property.2 capBound⟩
  invFun pair :=
    ⟨unsplice good cap tapeLength pair.val.1 pair.val.2,
      unsplice_lengths good cap tapeLength pair.val.1 pair.val.2
        pair.property.1 pair.property.2 capBound⟩
  left_inv pair := by
    apply Subtype.ext
    exact unsplice_splice good cap tapeLength pair.val.1 pair.val.2
      pair.property.1 pair.property.2 capBound
  right_inv pair := by
    apply Subtype.ext
    exact splice_unsplice good cap tapeLength pair.val.1 pair.val.2
      pair.property.1 pair.property.2 capBound

theorem uniform_splice_pair {Raw : Type*} (good : Raw → Bool)
    (cap tapeLength : Nat) (capBound : cap ≤ tapeLength)
    [Fintype (SourcePair Raw cap tapeLength)]
    [Fintype (TablePair Raw cap tapeLength)]
    [MeasurableSpace (SourcePair Raw cap tapeLength)]
    [MeasurableSingletonClass (SourcePair Raw cap tapeLength)]
    [MeasurableSpace (TablePair Raw cap tapeLength)]
    [MeasurableSingletonClass (TablePair Raw cap tapeLength)] :
    (ProbabilityTheory.uniformOn
      (Set.univ : Set (SourcePair Raw cap tapeLength))).map
        (spliceEquiv good cap tapeLength capBound) =
      ProbabilityTheory.uniformOn
        (Set.univ : Set (TablePair Raw cap tapeLength)) := by
  exact Cryptopals.FiniteSourceEquivUniform.uniform_equiv
    (spliceEquiv good cap tapeLength capBound)

end Cryptopals.FirstAcceptedVariableSplice
