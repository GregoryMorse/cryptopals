import Fault66FirstSuccessObservationInvariance

set_option autoImplicit false
set_option Elab.async false

/-! If two equally long candidate tapes have the same prefix through the
first tape's stopping point, and the two observations agree on just that
consumed prefix, the second tape stops after exactly the same candidates. -/
namespace Cryptopals.Fault66FirstSuccessPrefixInvariance

open Cryptopals.FaultOracle
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66FirstSuccessObservationInvariance

theorem first_success_used_eq_of_consumed_prefix {G : Type}
    (firstTarget secondTarget : G → Option Bool)
    (firstObserve secondObserve : G → Bool)
    (firstTape secondTape : List G)
    (lengthEq : firstTape.length = secondTape.length)
    (prefixEq :
      firstTape.take
        (firstSuccessSplit firstTarget firstObserve firstTape).1.length =
      secondTape.take
        (firstSuccessSplit firstTarget firstObserve firstTape).1.length)
    (agree : ∀ point ∈
      (firstSuccessSplit firstTarget firstObserve firstTape).1,
        firstTarget point = secondTarget point ∧
        firstObserve point = secondObserve point) :
    (firstSuccessSplit firstTarget firstObserve firstTape).1 =
      (firstSuccessSplit secondTarget secondObserve secondTape).1 := by
  induction firstTape generalizing secondTape with
  | nil =>
      cases secondTape with
      | nil => rfl
      | cons _ _ => simp at lengthEq
  | cons point rest ih =>
      cases secondTape with
      | nil => simp at lengthEq
      | cons other otherRest =>
          cases firstHit : scan firstTarget firstObserve [point] with
          | some bit =>
              have headEq : point = other := by
                simpa [firstSuccessSplit, firstHit] using prefixEq
              have headAgree := agree point (by
                simp [firstSuccessSplit, firstHit])
              have secondHit :
                  scan secondTarget secondObserve [other] = some bit := by
                subst other
                rw [← scan_single_eq_of_local_agreement
                  firstTarget secondTarget firstObserve secondObserve
                  point headAgree.1 headAgree.2]
                exact firstHit
              subst other
              simp [firstSuccessSplit, firstHit, secondHit]
          | none =>
              let usedRest :=
                (firstSuccessSplit firstTarget firstObserve rest).1
              have prefixCons :
                  point :: rest.take usedRest.length =
                  other :: otherRest.take usedRest.length := by
                simpa [firstSuccessSplit, firstHit, usedRest,
                  List.take_succ_cons] using prefixEq
              have headEq : point = other :=
                (List.cons.inj prefixCons).1
              have tailPrefix :
                  rest.take usedRest.length =
                  otherRest.take usedRest.length :=
                (List.cons.inj prefixCons).2
              have headAgree := agree point (by
                simp [firstSuccessSplit, firstHit])
              have secondHit :
                  scan secondTarget secondObserve [other] = none := by
                subst other
                rw [← scan_single_eq_of_local_agreement
                  firstTarget secondTarget firstObserve secondObserve
                  point headAgree.1 headAgree.2]
                exact firstHit
              subst other
              have tailAgree : ∀ item ∈ usedRest,
                  firstTarget item = secondTarget item ∧
                  firstObserve item = secondObserve item := by
                intro item member
                apply agree item
                simp only [firstSuccessSplit, firstHit, List.mem_cons]
                exact Or.inr member
              have tailLength : rest.length = otherRest.length := by
                simpa using lengthEq
              have tailEq := ih otherRest tailLength tailPrefix tailAgree
              simpa only [firstSuccessSplit, firstHit, secondHit] using
                congrArg (List.cons point) tailEq

end Cryptopals.Fault66FirstSuccessPrefixInvariance
