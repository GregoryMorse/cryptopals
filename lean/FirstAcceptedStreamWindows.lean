import FirstAcceptedStreamExact
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! Extract the full cap-sized windows actually reached by any successful
sequence of bounded first-accepted requests on one sequential stream. -/
namespace Cryptopals.FirstAcceptedStreamWindows

open Cryptopals.Rsa39FirstPrimeLaw
open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamExact

theorem consume_cost_le_cap {Raw : Type*}
    (good : Raw → Bool) (cap : Nat) (stream : List Raw) :
    (consume good cap stream).2.2 ≤ cap := by
  induction cap generalizing stream with
  | zero => simp [consume]
  | succ previous ih =>
      cases stream with
      | nil => simp [consume]
      | cons word rest =>
          by_cases accepted : good word = true
          · simp [consume, accepted]
          · have rejected : good word = false := by
              cases h : good word <;> simp_all
            have tail := ih rest
            simpa [consume, rejected] using Nat.succ_le_succ tail

theorem consume_length_conservation {Raw : Type*}
    (good : Raw → Bool) (cap : Nat) (stream : List Raw) :
    (consume good cap stream).2.1.length +
      (consume good cap stream).2.2 = stream.length := by
  induction cap generalizing stream with
  | zero => simp [consume]
  | succ previous ih =>
      cases stream with
      | nil => simp [consume]
      | cons word rest =>
          by_cases accepted : good word = true
          · simp [consume, accepted]
          · have rejected : good word = false := by
              cases h : good word <;> simp_all
            have tail := ih rest
            simp [consume, rejected]
            omega

theorem successful_stream_has_full_windows {Raw : Type*}
    (good : Raw → Bool) (cap requests : Nat)
    (stream outputs suffix : List Raw) (cost : Nat)
    (enough : cap * requests ≤ stream.length)
    (run : consumeMany good cap requests stream =
      some (outputs, suffix, cost)) :
    ∃ windows : List (List Raw),
      windows.length = requests ∧
      List.Forall₂
        (fun table output =>
          table.length = cap ∧ firstGood good table = some output)
        windows outputs ∧
      cost ≤ cap * requests := by
  induction requests generalizing stream outputs suffix cost with
  | zero =>
      have result : outputs = [] ∧ stream = suffix ∧ 0 = cost := by
        simpa [consumeMany] using run
      obtain ⟨rfl, rfl, rfl⟩ := result
      exact ⟨[], rfl, .nil, by simp⟩
  | succ previous ih =>
      let first := consume good cap stream
      cases found : first.1 with
      | none =>
          simp [consumeMany, first, found] at run
      | some raw =>
          cases tail : consumeMany good cap previous first.2.1 with
          | none =>
              simp [consumeMany, first, found, tail] at run
          | some report =>
              obtain ⟨tailOutputs, tailSuffix, tailCost⟩ := report
              have result' : raw :: tailOutputs = outputs ∧
                  tailSuffix = suffix ∧
                  first.2.2 + tailCost = cost := by
                simpa [consumeMany, first, found, tail] using run
              have result : outputs = raw :: tailOutputs ∧
                  suffix = tailSuffix ∧
                  cost = first.2.2 + tailCost :=
                ⟨result'.1.symm, result'.2.1.symm, result'.2.2.symm⟩
              have firstCost : first.2.2 ≤ cap :=
                consume_cost_le_cap good cap stream
              have lengthEq : first.2.1.length + first.2.2 =
                  stream.length :=
                consume_length_conservation good cap stream
              have mulSucc : cap * (previous + 1) =
                  cap * previous + cap := by ring
              have enoughCap : cap ≤ stream.length := by
                rw [mulSucc] at enough
                omega
              have remainingEnough : cap * previous ≤
                  first.2.1.length := by
                rw [mulSucc] at enough
                omega
              obtain ⟨laterWindows, laterLength, laterFound,
                laterCost⟩ := ih first.2.1 tailOutputs tailSuffix
                  tailCost remainingEnough tail
              have windowLength : (stream.take cap).length = cap := by
                simp [List.length_take, Nat.min_eq_left enoughCap]
              have firstFound : firstGood good (stream.take cap) =
                  some raw := by
                have same := consume_window_first good stream cap
                  enoughCap
                simpa only [first, found] using same.symm
              refine ⟨stream.take cap :: laterWindows, ?_, ?_, ?_⟩
              · simp [laterLength]
              · rw [result.1]
                exact .cons ⟨windowLength, firstFound⟩ laterFound
              · rw [result.2.2]
                rw [mulSucc]
                omega

theorem failed_stream_reaches_exhausted_window {Raw : Type*}
    (good : Raw → Bool) (cap requests : Nat)
    (stream : List Raw)
    (enough : cap * requests ≤ stream.length)
    (failed : consumeMany good cap requests stream = none) :
    ∃ (succeeded : Nat) (outputs beforeAbort afterAbort : List Raw)
      (cost : Nat),
      succeeded < requests ∧
      consumeMany good cap succeeded stream =
        some (outputs, beforeAbort, cost) ∧
      cap ≤ beforeAbort.length ∧
      firstGood good (beforeAbort.take cap) = none ∧
      consume good cap beforeAbort =
        (none, afterAbort, cap) ∧
      afterAbort = beforeAbort.drop cap ∧
      cost + cap ≤ cap * requests := by
  induction requests generalizing stream with
  | zero => simp [consumeMany] at failed
  | succ previous ih =>
      let first := consume good cap stream
      have mulSucc : cap * (previous + 1) =
          cap * previous + cap := by ring
      have enoughCap : cap ≤ stream.length := by
        rw [mulSucc] at enough
        omega
      cases found : first.1 with
      | none =>
          have noneFound : firstGood good (stream.take cap) = none := by
            have same := consume_window_first good stream cap enoughCap
            simpa only [first, found] using same.symm
          have abort := consume_window_none good stream cap
            enoughCap noneFound
          refine ⟨0, [], stream, stream.drop cap, 0,
            by omega, by simp [consumeMany], enoughCap,
            noneFound, abort, rfl, ?_⟩
          rw [mulSucc]
          omega
      | some raw =>
          cases tail : consumeMany good cap previous first.2.1 with
          | some report =>
              simp [consumeMany, first, found, tail] at failed
          | none =>
              have firstCost : first.2.2 ≤ cap :=
                consume_cost_le_cap good cap stream
              have lengthEq : first.2.1.length + first.2.2 =
                  stream.length :=
                consume_length_conservation good cap stream
              have tailEnough : cap * previous ≤
                  first.2.1.length := by
                rw [mulSucc] at enough
                omega
              obtain ⟨succeeded, outputs, beforeAbort,
                afterAbort, cost, short, prefixRun, abortEnough,
                noneFound, abort, afterEq, costBound⟩ :=
                ih first.2.1 tailEnough tail
              have combined : consumeMany good cap (succeeded + 1)
                  stream = some (raw :: outputs, beforeAbort,
                    first.2.2 + cost) := by
                simp [consumeMany, first, found, prefixRun]
              refine ⟨succeeded + 1, raw :: outputs,
                beforeAbort, afterAbort, first.2.2 + cost,
                by omega, combined, abortEnough, noneFound,
                abort, afterEq, ?_⟩
              rw [mulSucc]
              omega

end Cryptopals.FirstAcceptedStreamWindows
