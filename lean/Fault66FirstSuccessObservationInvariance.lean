import Fault66FirstSuccessSplit

set_option autoImplicit false
set_option Elab.async false

/-! The first-success stopping point is stable when target and observation
functions agree on the points consumed by the first run. No agreement on
unread suffix points is needed. -/
namespace Cryptopals.Fault66FirstSuccessObservationInvariance

open Cryptopals.FaultOracle
open Cryptopals.Fault66FirstSuccessSplit

theorem scan_single_eq_of_local_agreement {G : Type}
    (firstTarget secondTarget : G → Option Bool)
    (firstObserve secondObserve : G → Bool)
    (point : G)
    (targetEq : firstTarget point = secondTarget point)
    (observeEq : firstObserve point = secondObserve point) :
    scan firstTarget firstObserve [point] =
      scan secondTarget secondObserve [point] := by
  cases h : firstTarget point with
  | none => simp [scan, h, ← targetEq]
  | some bit =>
      cases observed : firstObserve point <;>
        simp [scan, h, observed, ← targetEq, ← observeEq]

theorem first_success_split_eq_of_consumed_agreement {G : Type}
    (firstTarget secondTarget : G → Option Bool)
    (firstObserve secondObserve : G → Bool)
    (points : List G)
    (agree : ∀ point ∈
      (firstSuccessSplit firstTarget firstObserve points).1,
        firstTarget point = secondTarget point ∧
        firstObserve point = secondObserve point) :
    firstSuccessSplit firstTarget firstObserve points =
      firstSuccessSplit secondTarget secondObserve points := by
  induction points with
  | nil => rfl
  | cons point rest ih =>
      cases firstHit : scan firstTarget firstObserve [point] with
      | some bit =>
          have pointAgree := agree point (by
            simp [firstSuccessSplit, firstHit])
          have secondHit :
              scan secondTarget secondObserve [point] = some bit := by
            rw [← scan_single_eq_of_local_agreement
              firstTarget secondTarget firstObserve secondObserve
              point pointAgree.1 pointAgree.2]
            exact firstHit
          simp [firstSuccessSplit, firstHit, secondHit]
      | none =>
          have pointAgree := agree point (by
            simp [firstSuccessSplit, firstHit])
          have secondHit :
              scan secondTarget secondObserve [point] = none := by
            rw [← scan_single_eq_of_local_agreement
              firstTarget secondTarget firstObserve secondObserve
              point pointAgree.1 pointAgree.2]
            exact firstHit
          have tailAgree : ∀ item ∈
              (firstSuccessSplit firstTarget firstObserve rest).1,
                firstTarget item = secondTarget item ∧
                firstObserve item = secondObserve item := by
            intro item member
            exact agree item (by
              simp [firstSuccessSplit, firstHit, member])
          have tailEq := ih tailAgree
          simp [firstSuccessSplit, firstHit, secondHit, tailEq]

end Cryptopals.Fault66FirstSuccessObservationInvariance
