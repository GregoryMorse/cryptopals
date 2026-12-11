import Fault66FirstSuccessCost
import Fault66FirstSuccessObservationInvariance
import Fault66IndexedCurrentPrefixCausality
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! A scan's reachability of candidate count `count` is determined by the
first `count` candidate points and their local target/observation values.
No observation of the unread suffix is needed. -/
namespace Cryptopals.Fault66FirstSuccessReachedPrefix

open Cryptopals.FaultOracle
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66FirstSuccessObservationInvariance
open Cryptopals.Fault66IndexedCurrentPrefixCausality

theorem first_success_used_take {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) (count : Nat) :
    (firstSuccessSplit target observe (tape.take count)).1 =
      (firstSuccessSplit target observe tape).1.take count := by
  induction tape generalizing count with
  | nil => simp [firstSuccessSplit]
  | cons point rest ih =>
      cases count with
      | zero => simp [firstSuccessSplit]
      | succ shorter =>
          cases hit : scan target observe [point] with
          | some bit =>
              simp [firstSuccessSplit, hit]
          | none =>
              simpa [firstSuccessSplit, hit,
                List.take_succ_cons] using
                congrArg (List.cons point) (ih shorter)

theorem scan_reaches_count_iff_of_prefix_agreement {G : Type}
    (firstTarget secondTarget : G → Option Bool)
    (firstObserve secondObserve : G → Bool)
    (firstTape secondTape : List G) (count : Nat)
    (prefixEq : firstTape.take count = secondTape.take count)
    (agree : ∀ point ∈ firstTape.take count,
      firstTarget point = secondTarget point ∧
      firstObserve point = secondObserve point) :
    count ≤ (scanWithCounts firstTarget firstObserve firstTape).2.1 ↔
      count ≤ (scanWithCounts secondTarget secondObserve secondTape).2.1 := by
  let firstPrefix := firstTape.take count
  have localAgree : ∀ point ∈
      (firstSuccessSplit firstTarget firstObserve firstPrefix).1,
      firstTarget point = secondTarget point ∧
      firstObserve point = secondObserve point := by
    intro point member
    apply agree point
    change point ∈ firstPrefix
    rw [← split_reconstructs firstTarget firstObserve firstPrefix]
    exact List.mem_append.mpr (Or.inl member)
  have splitEq := first_success_split_eq_of_consumed_agreement
    firstTarget secondTarget firstObserve secondObserve
    firstPrefix localAgree
  have usedTakeEq :
      (firstSuccessSplit firstTarget firstObserve firstTape).1.take
          count =
      (firstSuccessSplit secondTarget secondObserve secondTape).1.take
          count := by
    rw [← first_success_used_take firstTarget firstObserve
      firstTape count]
    rw [← first_success_used_take secondTarget secondObserve
      secondTape count]
    rw [← prefixEq]
    exact congrArg Prod.fst splitEq
  have lengthEq := congrArg List.length usedTakeEq
  simp only [List.length_take] at lengthEq
  rw [scan_with_counts_consumed_length,
    scan_with_counts_consumed_length]
  omega

theorem lazy_scan_reaches_count_iff_of_prefix_agreement {G : Type}
    (firstTarget secondTarget : G → Option Bool)
    (firstObserve secondObserve : G → Bool)
    (firstTape secondTape : List G) (count : Nat)
    (prefixEq : firstTape.take count = secondTape.take count)
    (agree : ∀ point ∈ firstTape.take count,
      firstTarget point = secondTarget point ∧
      firstObserve point = secondObserve point) :
    count ≤ (scanWithCounts firstTarget firstObserve
      (firstSuccessSplit firstTarget firstObserve firstTape).1).2.1 ↔
    count ≤ (scanWithCounts secondTarget secondObserve
      (firstSuccessSplit secondTarget secondObserve secondTape).1).2.1 := by
  rw [scan_with_counts_first_split_length,
    scan_with_counts_first_split_length]
  rw [← scan_with_counts_consumed_length firstTarget firstObserve firstTape,
    ← scan_with_counts_consumed_length secondTarget secondObserve secondTape]
  exact scan_reaches_count_iff_of_prefix_agreement
    firstTarget secondTarget firstObserve secondObserve
    firstTape secondTape count prefixEq agree

end Cryptopals.Fault66FirstSuccessReachedPrefix
