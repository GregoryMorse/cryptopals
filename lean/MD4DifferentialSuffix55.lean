import MD4TailTrace55
import Mathlib.Data.List.GetD

set_option autoImplicit false

namespace Cryptopals.MD4DifferentialSuffix55

open Cryptopals.MD4TailTrace55
abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

theorem wang_unchanged_word (block : WordBlock) (index : Nat)
    (within : index < 16)
    (notOne : index ≠ 1) (notTwo : index ≠ 2) (notTwelve : index ≠ 12) :
    (Cryptopals.MD4WordEncoding55.differentialBlock block)[index] =
      block[index] := by
  simp [Cryptopals.MD4WordEncoding55.differentialBlock,
    Cryptopals.MD4Collision.applyWangDifferential,
    eq_comm, notOne, notTwo, notTwelve]

theorem suffix_word_index_untouched (step : Nat)
    (lower : 41 ≤ step) (upper : step < 48) :
    let index := Cryptopals.MD4.wordIndex (step / 16) (step % 16)
    index < 16 ∧ index ≠ 1 ∧ index ≠ 2 ∧ index ≠ 12 := by
  have cases : step = 41 ∨ step = 42 ∨ step = 43 ∨ step = 44 ∨
      step = 45 ∨ step = 46 ∨ step = 47 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem suffix_word_matches (block : WordBlock) (step : Nat)
    (lower : 41 ≤ step) (upper : step < 48) :
    block.toList.getD (Cryptopals.MD4.wordIndex (step / 16) (step % 16)) 0 =
      (Cryptopals.MD4WordEncoding55.differentialBlock block).toList.getD
        (Cryptopals.MD4.wordIndex (step / 16) (step % 16)) 0 := by
  obtain ⟨within, notOne, notTwo, notTwelve⟩ :=
    suffix_word_index_untouched step lower upper
  let index := Cryptopals.MD4.wordIndex (step / 16) (step % 16)
  rw [List.getD_eq_getElem block.toList 0 (by simpa using within),
    List.getD_eq_getElem
      (Cryptopals.MD4WordEncoding55.differentialBlock block).toList 0
      (by simpa using within)]
  exact (wang_unchanged_word block index within notOne notTwo notTwelve).symm

theorem round_step_matches_of_word (state : Cryptopals.MD4.State)
    (left right : WordBlock) (round step : Nat)
    (same : left.toList.getD (Cryptopals.MD4.wordIndex round step) 0 =
      right.toList.getD (Cryptopals.MD4.wordIndex round step) 0) :
    Cryptopals.MD4.roundStep state round step left =
      Cryptopals.MD4.roundStep state round step right := by
  unfold Cryptopals.MD4.roundStep
  rw [same]

theorem equal_state_survives_suffix_step (block : WordBlock) (step : Nat)
    (lower : 41 ≤ step) (upper : step < 48)
    (same : traceAt block step =
      traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) step) :
    traceAt block (step + 1) =
      traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) (step + 1) := by
  rw [trace_at_succ, trace_at_succ, same]
  exact round_step_matches_of_word
    (traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) step)
    block (Cryptopals.MD4WordEncoding55.differentialBlock block)
    (step / 16) (step % 16) (suffix_word_matches block step lower upper)

/-- After the last Wang-edited word is read at step 40, every remaining
    message word agrees; equal states after 41 steps stay equal to the end. -/
theorem equal_after_step_40_implies_equal_final (block : WordBlock)
    (same : traceAt block 41 =
      traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 41) :
    Cryptopals.MD4WordEncoding55.wordTraceFinal block =
      Cryptopals.MD4WordEncoding55.wordTraceFinal
        (Cryptopals.MD4WordEncoding55.differentialBlock block) := by
  have at42 := equal_state_survives_suffix_step block 41 (by decide) (by decide) same
  have at43 := equal_state_survives_suffix_step block 42 (by decide) (by decide) at42
  have at44 := equal_state_survives_suffix_step block 43 (by decide) (by decide) at43
  have at45 := equal_state_survives_suffix_step block 44 (by decide) (by decide) at44
  have at46 := equal_state_survives_suffix_step block 45 (by decide) (by decide) at45
  have at47 := equal_state_survives_suffix_step block 46 (by decide) (by decide) at46
  have at48 := equal_state_survives_suffix_step block 47 (by decide) (by decide) at47
  simpa only [final_trace_eq_trace_at] using at48

theorem equal_after_step_40_implies_digest (block : WordBlock)
    (same : traceAt block 41 =
      traceAt (Cryptopals.MD4WordEncoding55.differentialBlock block) 41) :
    Cryptopals.MD4.digest (Cryptopals.MD4Collision.message block.toList) =
      Cryptopals.MD4.digest (Cryptopals.MD4Collision.message
        (Cryptopals.MD4Collision.applyWangDifferential block.toList)) := by
  exact Cryptopals.MD4WordEncoding55.equal_word_traces_imply_digest block
    (equal_after_step_40_implies_equal_final block same)

end Cryptopals.MD4DifferentialSuffix55
