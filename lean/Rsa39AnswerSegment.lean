import Rsa39AnswerPrefix

/-!
A contiguous segment of a completed source answer list is produced by
consecutive real sampler calls. This is generic over the adaptive controller
and is used to turn a reported RSA witness list into actual sampler results.
-/

namespace Cryptopals.Rsa39AnswerSegment

open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39AnswerPrefix
open Cryptopals.Rsa39SourceCursor

theorem take_head_drop {α : Type*} (values : List α)
    (k : Nat) (hk : k < values.length) :
    values = values.take k ++ [values[k]] ++ values.drop (k + 1) := by
  conv_lhs => rw [← List.take_append_drop k values]
  rw [List.drop_eq_getElem_cons hk]
  simp

/-- Every prefix of the specified final segment occurred exactly `k`
source steps after its starting state; no idle step can intervene. -/
theorem stateAt_segment_prefix
    (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (start : RunState)
    (earlier final : Nat) (pre later : List (Option Nat))
    (values : List Nat)
    (hOrder : earlier ≤ final)
    (hStart : (stateAt choose bytes earlier start).answers = pre)
    (hFinal : (stateAt choose bytes final start).answers =
      pre ++ values.map some ++ later)
    (k : Nat) (hk : k ≤ values.length) :
    earlier + k ≤ final ∧
      (stateAt choose bytes (earlier + k) start).answers =
        pre ++ (values.take k).map some := by
  induction k with
  | zero => simpa using And.intro hOrder hStart
  | succ k ih =>
      have hk' : k ≤ values.length := by omega
      have hIndex : k < values.length := by omega
      obtain ⟨hCurrentOrder, hCurrent⟩ := ih hk'
      have hFinalHead :
          (stateAt choose bytes final start).answers =
            (stateAt choose bytes (earlier + k) start).answers ++
              [some values[k]] ++
                ((values.drop (k + 1)).map some ++ later) := by
        have hMap : values.map some =
            (values.take k).map some ++ [some values[k]] ++
              (values.drop (k + 1)).map some := by
          simpa only [List.map_append, List.map_cons, List.map_nil] using
            congrArg (List.map some) (take_head_drop values k hIndex)
        rw [hFinal, hCurrent, hMap]
        simp [List.append_assoc]
      obtain ⟨spec, hChoose⟩ := stateAt_active_of_future_answer
        choose bytes start (earlier + k) final (some values[k])
        ((values.drop (k + 1)).map some ++ later)
        hCurrentOrder hFinalHead
      obtain ⟨hStrict, hSample⟩ := stateAt_next_answer_of_final_head
        choose bytes start (earlier + k) final spec values[k]
        ((values.drop (k + 1)).map some ++ later)
        hCurrentOrder hChoose hFinalHead
      have hNext :
          (stateAt choose bytes (earlier + (k + 1)) start).answers =
            (stateAt choose bytes (earlier + k) start).answers ++
              [some values[k]] := by
        have hStep : earlier + (k + 1) = earlier + k + 1 := by omega
        rw [hStep]
        change (advance choose bytes
          (stateAt choose bytes (earlier + k) start)).answers = _
        simp [advance, hChoose, hSample]
      constructor
      · omega
      · rw [hNext, hCurrent]
        have hMapIndex : k < (values.map some).length := by
          simpa using hIndex
        simpa using
          (List.take_succ_eq_append_getElem
            (l := values.map some) hMapIndex).symm

/-- The value at every segment index is the actual result of the source
sampler chosen at that step, even with adaptive call specifications. -/
theorem stateAt_segment_sampled
    (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (start : RunState)
    (earlier final : Nat) (pre later : List (Option Nat))
    (values : List Nat)
    (hOrder : earlier ≤ final)
    (hStart : (stateAt choose bytes earlier start).answers = pre)
    (hFinal : (stateAt choose bytes final start).answers =
      pre ++ values.map some ++ later)
    (k : Nat) (hk : k < values.length) :
    ∃ spec : CallSpec,
      choose (stateAt choose bytes (earlier + k) start) = some spec ∧
      (sampleLoop spec.bound spec.width bytes 256
        (stateAt choose bytes (earlier + k) start).cursor).1 =
          some values[k] := by
  obtain ⟨hCurrentOrder, hCurrent⟩ :=
    stateAt_segment_prefix choose bytes start earlier final
      pre later values hOrder hStart hFinal k (by omega)
  have hMap : values.map some =
      (values.take k).map some ++ [some values[k]] ++
        (values.drop (k + 1)).map some := by
    simpa only [List.map_append, List.map_cons, List.map_nil] using
      congrArg (List.map some) (take_head_drop values k hk)
  have hFinalHead : (stateAt choose bytes final start).answers =
      (stateAt choose bytes (earlier + k) start).answers ++
        [some values[k]] ++
          ((values.drop (k + 1)).map some ++ later) := by
    rw [hFinal, hCurrent, hMap]
    simp [List.append_assoc]
  obtain ⟨spec, hChoose⟩ := stateAt_active_of_future_answer
    choose bytes start (earlier + k) final (some values[k])
    ((values.drop (k + 1)).map some ++ later)
    hCurrentOrder hFinalHead
  have hSample := (stateAt_next_answer_of_final_head
    choose bytes start (earlier + k) final spec values[k]
    ((values.drop (k + 1)).map some ++ later)
    hCurrentOrder hChoose hFinalHead).2
  exact ⟨spec, hChoose, hSample⟩

end Cryptopals.Rsa39AnswerSegment
