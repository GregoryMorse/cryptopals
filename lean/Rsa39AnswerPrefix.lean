import Rsa39ObservedAbort

/-!
The source interpreter appends zero or one sampler answer per step. Every
prefix of the final answer list therefore occurred at an actual earlier
source step, even when a bounded sampler aborts or the controller stops.
-/

namespace Cryptopals.Rsa39AnswerPrefix

open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39SourceCursor

theorem stateAt_realizes_answer_prefix
    (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (steps n : Nat)
    (hn : n ≤ (stateAt choose bytes steps sourceStart).answers.length) :
    ∃ earlier ≤ steps,
      (stateAt choose bytes earlier sourceStart).answers =
        (stateAt choose bytes steps sourceStart).answers.take n := by
  induction steps generalizing n with
  | zero =>
      have hnZero : n = 0 := by
        simpa [stateAt, sourceStart] using hn
      subst n
      exact ⟨0, Nat.le_refl _, by simp [stateAt, sourceStart]⟩
  | succ steps ih =>
      let previous := stateAt choose bytes steps sourceStart
      cases hChoose : choose previous with
      | none =>
          have hSame : stateAt choose bytes (steps + 1) sourceStart =
              previous := by
            simp [stateAt, advance, hChoose, previous]
          have hnPrevious : n ≤ previous.answers.length := by
            simpa [hSame] using hn
          obtain ⟨earlier, hEarlier, hPrefix⟩ := ih n hnPrevious
          refine ⟨earlier, by omega, ?_⟩
          simpa [hSame, previous] using hPrefix
      | some spec =>
          have hAnswers :
              (stateAt choose bytes (steps + 1) sourceStart).answers =
                previous.answers ++
                  [(sampleLoop spec.bound spec.width bytes 256
                    previous.cursor).1] := by
            simp [stateAt, advance, hChoose, previous]
          by_cases hShort : n ≤ previous.answers.length
          · obtain ⟨earlier, hEarlier, hPrefix⟩ := ih n hShort
            refine ⟨earlier, by omega, ?_⟩
            rw [hAnswers, List.take_append_of_le_length hShort]
            simpa only [previous] using hPrefix
          · have hAll : n =
                (stateAt choose bytes (steps + 1) sourceStart).answers.length := by
              rw [hAnswers] at hn ⊢
              simp only [List.length_append, List.length_singleton] at hn ⊢
              omega
            refine ⟨steps + 1, Nat.le_refl _, ?_⟩
            simp [hAll]

/-- Later interpreter states can only append sampler answers. -/
theorem stateAt_answers_extend
    (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (start : RunState) (extra : Nat) :
    ∃ later,
      (stateAt choose bytes extra start).answers =
        start.answers ++ later := by
  induction extra with
  | zero => exact ⟨[], by simp [stateAt]⟩
  | succ extra ih =>
      obtain ⟨later, hEarlier⟩ := ih
      let previous := stateAt choose bytes extra start
      cases hChoose : choose previous with
      | none =>
          exact ⟨later, by
            simp [stateAt, advance, hChoose, previous, hEarlier]⟩
      | some spec =>
          exact ⟨later ++
            [(sampleLoop spec.bound spec.width bytes 256
              previous.cursor).1], by
            simp [stateAt, advance, hChoose, previous,
              hEarlier, List.append_assoc]⟩

theorem stateAt_answers_mono
    (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (start : RunState)
    (earlier later : Nat) (hOrder : earlier ≤ later) :
    ∃ tail,
      (stateAt choose bytes later start).answers =
        (stateAt choose bytes earlier start).answers ++ tail := by
  have hSplit : later = earlier + (later - earlier) := by omega
  rw [hSplit, stateAt_add]
  exact stateAt_answers_extend choose bytes
    (stateAt choose bytes earlier start) (later - earlier)

theorem stateAt_stays_if_none
    (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (state : RunState)
    (hNone : choose state = none) (extra : Nat) :
    stateAt choose bytes extra state = state := by
  induction extra with
  | zero => rfl
  | succ extra ih =>
      simp [stateAt, ih, advance, hNone]

/-- A proper extension of the answer list rules out an idle controller at
the earlier source step. -/
theorem stateAt_active_of_future_answer
    (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (start : RunState)
    (earlier final : Nat) (result : Option Nat)
    (suffix : List (Option Nat))
    (hOrder : earlier ≤ final)
    (hFinal : (stateAt choose bytes final start).answers =
      (stateAt choose bytes earlier start).answers ++
        [result] ++ suffix) :
    ∃ spec, choose (stateAt choose bytes earlier start) = some spec := by
  let current := stateAt choose bytes earlier start
  cases hChoice : choose current with
  | some spec => exact ⟨spec, rfl⟩
  | none =>
      have hSplit : final = earlier + (final - earlier) := by omega
      have hSame : stateAt choose bytes final start = current := by
        rw [hSplit, stateAt_add]
        exact stateAt_stays_if_none choose bytes current hChoice _
      rw [hSame] at hFinal
      change current.answers =
        current.answers ++ [result] ++ suffix at hFinal
      have hLength := congrArg List.length hFinal
      simp only [List.length_append, List.length_singleton] at hLength
      omega

/-- If the final answer list has a specified next value after a live
prefix, that value must be the actual bounded-sampler result at this step. -/
theorem stateAt_next_answer_of_final_head
    (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (start : RunState)
    (earlier final : Nat) (spec : CallSpec) (value : Nat)
    (suffix : List (Option Nat))
    (hOrder : earlier ≤ final)
    (hChoose : choose (stateAt choose bytes earlier start) = some spec)
    (hFinal : (stateAt choose bytes final start).answers =
      (stateAt choose bytes earlier start).answers ++
        [some value] ++ suffix) :
    earlier < final ∧
      (sampleLoop spec.bound spec.width bytes 256
        (stateAt choose bytes earlier start).cursor).1 = some value := by
  have hStrict : earlier < final := by
    by_contra hNot
    have hEq : earlier = final := by omega
    rw [← hEq] at hFinal
    have hLength := congrArg List.length hFinal
    simp only [List.length_append, List.length_singleton] at hLength
    omega
  let current := stateAt choose bytes earlier start
  have hNext : (stateAt choose bytes (earlier + 1) start).answers =
      current.answers ++
        [(sampleLoop spec.bound spec.width bytes 256 current.cursor).1] := by
    change (advance choose bytes current).answers = _
    simp [advance, hChoose, current]
  obtain ⟨tail, hLater⟩ := stateAt_answers_mono choose bytes start
    (earlier + 1) final (by omega)
  rw [hNext] at hLater
  rw [hFinal] at hLater
  have hHeads : [some value] ++ suffix =
      [(sampleLoop spec.bound spec.width bytes 256 current.cursor).1] ++
        tail := by
    have hEq : current.answers ++ ([some value] ++ suffix) =
        current.answers ++
          ([(sampleLoop spec.bound spec.width bytes 256
            current.cursor).1] ++ tail) := by
      simpa [current, List.append_assoc] using hLater
    exact List.append_cancel_left hEq
  have hValue : some value =
      (sampleLoop spec.bound spec.width bytes 256 current.cursor).1 := by
    simpa using congrArg List.head? hHeads
  exact ⟨hStrict, hValue.symm⟩

end Cryptopals.Rsa39AnswerPrefix
