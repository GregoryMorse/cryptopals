import FirstAcceptedFreshFiller
import FiniteSourceEquivUniform
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! A capped first-accepted request can exchange the unread suffix of its
    finite raw block with an independent filler block. The exchange is an
    involution: the stopping position is unchanged by the exchanged suffix. -/
namespace Cryptopals.FirstAcceptedStoppedSwap

open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamWindows
open Cryptopals.FirstAcceptedFreshFiller

def stoppedCost {Raw : Type*} (good : Raw → Bool) (cap : Nat)
    (stream : List Raw) : Nat :=
  (consume good cap stream).2.2

theorem stopped_cost_prefix_stable {Raw : Type*}
    (good : Raw → Bool) (cap : Nat) (stream suffix : List Raw)
    (enough : cap ≤ stream.length) :
    stoppedCost good cap
        (stream.take (stoppedCost good cap stream) ++ suffix) =
      stoppedCost good cap stream := by
  induction cap generalizing stream with
  | zero => simp [stoppedCost, consume]
  | succ previous ih =>
      cases stream with
      | nil => simp at enough
      | cons word rest =>
          have restEnough : previous ≤ rest.length := by
            simp only [List.length_cons] at enough
            omega
          cases accepted : good word with
          | true => simp [stoppedCost, consume, accepted]
          | false =>
              have tail := ih rest restEnough
              have costEq : stoppedCost good (previous + 1) (word :: rest) =
                  stoppedCost good previous rest + 1 := by
                simp [stoppedCost, consume, accepted]
              rw [costEq]
              have takeEq :
                  (word :: rest).take (stoppedCost good previous rest + 1) =
                    word :: rest.take (stoppedCost good previous rest) := by
                simpa [Nat.add_comm] using
                  (List.take_succ_cons (a := word) (as := rest)
                    (i := stoppedCost good previous rest))
              rw [takeEq]
              simpa [stoppedCost, consume, accepted] using
                congrArg Nat.succ tail

def stoppedSwap {Raw : Type*} (good : Raw → Bool) (cap : Nat)
    (first second : List Raw) : List Raw × List Raw :=
  let cost := stoppedCost good cap first
  (first.take cost ++ second.drop cost,
    second.take cost ++ first.drop cost)

theorem stopped_swap_cost_stable {Raw : Type*}
    (good : Raw → Bool) (cap : Nat) (first second : List Raw)
    (enough : cap ≤ first.length) :
    stoppedCost good cap (stoppedSwap good cap first second).1 =
      stoppedCost good cap first := by
  exact stopped_cost_prefix_stable good cap first
    (second.drop (stoppedCost good cap first)) enough

theorem stopped_swap_first_good_stable {Raw : Type*}
    (good : Raw → Bool) (cap : Nat) (first second : List Raw)
    (firstFull : cap ≤ first.length) (secondFull : second.length = cap) :
    Cryptopals.Rsa39FirstPrimeLaw.firstGood good
        (stoppedSwap good cap first second).1 =
      (consume good cap first).1 := by
  let cost := stoppedCost good cap first
  have costBound : cost ≤ cap := consume_cost_le_cap good cap first
  have dropLength : (second.drop cost).length = cap - cost := by
    simp [List.length_drop, secondFull]
  have fillEq :
      filledWindow good cap first (second.drop cost) =
        (stoppedSwap good cap first second).1 := by
    simp only [filledWindow, stoppedSwap]
    change first.take cost ++ (second.drop cost).take (cap - cost) =
      first.take cost ++ second.drop cost
    rw [List.take_of_length_le (Nat.le_of_eq dropLength)]
  rw [← fillEq]
  exact filled_window_first_good good cap first (second.drop cost) firstFull

theorem stopped_swap_involutive {Raw : Type*}
    (good : Raw → Bool) (cap : Nat) (first second : List Raw)
    (enough : cap ≤ first.length) (enoughSecond : cap ≤ second.length) :
    stoppedSwap good cap
        (stoppedSwap good cap first second).1
        (stoppedSwap good cap first second).2 =
      (first, second) := by
  let cost := stoppedCost good cap first
  have costBound : cost ≤ first.length := by
    exact (consume_cost_le_cap good cap first).trans enough
  have firstTakeLength : (first.take cost).length = cost := by
    simp [List.length_take, Nat.min_eq_left costBound]
  have secondTakeLength : (second.take cost).length = cost := by
    have bound : cost ≤ second.length :=
      (consume_cost_le_cap good cap first).trans enoughSecond
    simp [List.length_take, Nat.min_eq_left bound]
  have stable := stopped_swap_cost_stable good cap first second enough
  have firstTake : (first.take cost ++ second.drop cost).take cost =
      first.take cost := by
    calc
      _ = (first.take cost ++ second.drop cost).take
          (first.take cost).length := by rw [firstTakeLength]
      _ = first.take cost := List.take_append_length
  have secondTake : (second.take cost ++ first.drop cost).take cost =
      second.take cost := by
    calc
      _ = (second.take cost ++ first.drop cost).take
          (second.take cost).length := by rw [secondTakeLength]
      _ = second.take cost := List.take_append_length
  have firstDrop : (first.take cost ++ second.drop cost).drop cost =
      second.drop cost := by
    calc
      _ = (first.take cost ++ second.drop cost).drop
          (first.take cost).length := by rw [firstTakeLength]
      _ = second.drop cost := List.drop_append_length
  have secondDrop : (second.take cost ++ first.drop cost).drop cost =
      first.drop cost := by
    calc
      _ = (second.take cost ++ first.drop cost).drop
          (second.take cost).length := by rw [secondTakeLength]
      _ = first.drop cost := List.drop_append_length
  simp only [stoppedSwap] at stable ⊢
  rw [stable]
  rw [firstTake, secondDrop, secondTake, firstDrop]
  simp only [List.take_append_drop]

theorem stopped_swap_preserves_full_lengths {Raw : Type*}
    (good : Raw → Bool) (cap : Nat) (first second : List Raw)
    (firstFull : first.length = cap) (secondFull : second.length = cap) :
    (stoppedSwap good cap first second).1.length = cap ∧
      (stoppedSwap good cap first second).2.length = cap := by
  let cost := stoppedCost good cap first
  have costBound : cost ≤ cap := by
    exact consume_cost_le_cap good cap first
  have firstTake : (first.take cost).length = cost := by
    simp [List.length_take, firstFull, Nat.min_eq_left costBound]
  have secondTake : (second.take cost).length = cost := by
    simp [List.length_take, secondFull, Nat.min_eq_left costBound]
  have firstDrop : (first.drop cost).length = cap - cost := by
    simp [List.length_drop, firstFull]
  have secondDrop : (second.drop cost).length = cap - cost := by
    simp [List.length_drop, secondFull]
  change (first.take cost ++ second.drop cost).length = cap ∧
    (second.take cost ++ first.drop cost).length = cap
  simp only [List.length_append, firstTake, secondDrop,
    secondTake, firstDrop]
  constructor <;> omega

abbrev FullPair (Raw : Type*) (cap : Nat) :=
  {pair : List Raw × List Raw //
    pair.1.length = cap ∧ pair.2.length = cap}

def swapFull {Raw : Type*} (good : Raw → Bool) (cap : Nat)
    (pair : FullPair Raw cap) : FullPair Raw cap :=
  ⟨stoppedSwap good cap pair.val.1 pair.val.2,
    stopped_swap_preserves_full_lengths good cap pair.val.1 pair.val.2
      pair.property.1 pair.property.2⟩

theorem swap_full_involutive {Raw : Type*}
    (good : Raw → Bool) (cap : Nat) (pair : FullPair Raw cap) :
    swapFull good cap (swapFull good cap pair) = pair := by
  apply Subtype.ext
  exact stopped_swap_involutive good cap pair.val.1 pair.val.2
    (Nat.le_of_eq pair.property.1.symm)
    (Nat.le_of_eq pair.property.2.symm)

def swapEquiv {Raw : Type*} (good : Raw → Bool) (cap : Nat) :
    FullPair Raw cap ≃ FullPair Raw cap where
  toFun := swapFull good cap
  invFun := swapFull good cap
  left_inv := swap_full_involutive good cap
  right_inv := swap_full_involutive good cap

theorem uniform_full_pair_swap
    {Raw : Type*} (good : Raw → Bool) (cap : Nat)
    [Fintype (FullPair Raw cap)]
    [MeasurableSpace (FullPair Raw cap)]
    [MeasurableSingletonClass (FullPair Raw cap)] :
    (ProbabilityTheory.uniformOn
      (Set.univ : Set (FullPair Raw cap))).map (swapEquiv good cap) =
        ProbabilityTheory.uniformOn
          (Set.univ : Set (FullPair Raw cap)) := by
  exact Cryptopals.FiniteSourceEquivUniform.uniform_equiv
    (swapEquiv good cap)

end Cryptopals.FirstAcceptedStoppedSwap
