import MD4WordEncoding55
import MD4Path55Core

set_option autoImplicit false

namespace Cryptopals.MD4TailTrace55

abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock
abbrev State := Cryptopals.MD4.State

def traceAt (block : WordBlock) (steps : Nat) : State :=
  (List.range steps).foldl
    (fun state index => Cryptopals.MD4.roundStep state
      (index / 16) (index % 16) block)
    Cryptopals.MD4.initial

theorem trace_at_succ (block : WordBlock) (steps : Nat) :
    traceAt block (steps + 1) =
      Cryptopals.MD4.roundStep (traceAt block steps)
        (steps / 16) (steps % 16) block := by
  simp only [traceAt, List.range_succ, List.foldl_append, List.foldl_cons,
    List.foldl_nil]

theorem step_word_eq_trace_at (block : WordBlock) (index : Nat)
    (within : index < 48) :
    Cryptopals.MD4Path55.stepWord block index =
      (traceAt block (index + 1))[1] := by
  simp only [Cryptopals.MD4Path55.stepWord, traceAt]
  simp [Nat.ne_of_lt within]

theorem trace_step_zero (block : WordBlock) (steps : Nat) :
    (traceAt block (steps + 1))[0] = (traceAt block steps)[3] := by
  rw [trace_at_succ]
  rfl

theorem trace_step_two (block : WordBlock) (steps : Nat) :
    (traceAt block (steps + 1))[2] = (traceAt block steps)[1] := by
  rw [trace_at_succ]
  rfl

theorem trace_step_three (block : WordBlock) (steps : Nat) :
    (traceAt block (steps + 1))[3] = (traceAt block steps)[2] := by
  rw [trace_at_succ]
  rfl

theorem final_trace_eq_trace_at (block : WordBlock) :
    Cryptopals.MD4WordEncoding55.wordTraceFinal block =
      traceAt block 48 := by
  rfl

theorem final_component_zero (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.wordTraceFinal block)[0] =
      Cryptopals.MD4Path55.stepWord block 44 := by
  rw [final_trace_eq_trace_at]
  calc
    (traceAt block 48)[0] = (traceAt block 47)[3] := trace_step_zero block 47
    _ = (traceAt block 46)[2] := trace_step_three block 46
    _ = (traceAt block 45)[1] := trace_step_two block 45
    _ = Cryptopals.MD4Path55.stepWord block 44 :=
      (step_word_eq_trace_at block 44 (by decide)).symm

theorem final_component_one (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.wordTraceFinal block)[1] =
      Cryptopals.MD4Path55.stepWord block 47 := by
  rw [final_trace_eq_trace_at]
  exact (step_word_eq_trace_at block 47 (by decide)).symm

theorem final_component_two (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.wordTraceFinal block)[2] =
      Cryptopals.MD4Path55.stepWord block 46 := by
  rw [final_trace_eq_trace_at]
  calc
    (traceAt block 48)[2] = (traceAt block 47)[1] := trace_step_two block 47
    _ = Cryptopals.MD4Path55.stepWord block 46 :=
      (step_word_eq_trace_at block 46 (by decide)).symm

theorem final_component_three (block : WordBlock) :
    (Cryptopals.MD4WordEncoding55.wordTraceFinal block)[3] =
      Cryptopals.MD4Path55.stepWord block 45 := by
  rw [final_trace_eq_trace_at]
  calc
    (traceAt block 48)[3] = (traceAt block 47)[2] := trace_step_three block 47
    _ = (traceAt block 46)[1] := trace_step_two block 46
    _ = Cryptopals.MD4Path55.stepWord block 45 :=
      (step_word_eq_trace_at block 45 (by decide)).symm

/-- A three-register shift makes the final four newly computed outputs
    exactly the four words in the terminal MD4 state, in rotated order. -/
theorem equal_final_trace_iff_last_four_outputs (left right : WordBlock) :
    Cryptopals.MD4WordEncoding55.wordTraceFinal left =
        Cryptopals.MD4WordEncoding55.wordTraceFinal right ↔
      Cryptopals.MD4Path55.stepWord left 44 =
          Cryptopals.MD4Path55.stepWord right 44 ∧
      Cryptopals.MD4Path55.stepWord left 45 =
          Cryptopals.MD4Path55.stepWord right 45 ∧
      Cryptopals.MD4Path55.stepWord left 46 =
          Cryptopals.MD4Path55.stepWord right 46 ∧
      Cryptopals.MD4Path55.stepWord left 47 =
          Cryptopals.MD4Path55.stepWord right 47 := by
  constructor
  · intro same
    constructor
    · calc
        Cryptopals.MD4Path55.stepWord left 44 =
            (Cryptopals.MD4WordEncoding55.wordTraceFinal left)[0] :=
              (final_component_zero left).symm
        _ = (Cryptopals.MD4WordEncoding55.wordTraceFinal right)[0] :=
          congrArg (fun state : State => state[0]) same
        _ = Cryptopals.MD4Path55.stepWord right 44 := final_component_zero right
    constructor
    · calc
        Cryptopals.MD4Path55.stepWord left 45 =
            (Cryptopals.MD4WordEncoding55.wordTraceFinal left)[3] :=
              (final_component_three left).symm
        _ = (Cryptopals.MD4WordEncoding55.wordTraceFinal right)[3] :=
          congrArg (fun state : State => state[3]) same
        _ = Cryptopals.MD4Path55.stepWord right 45 := final_component_three right
    constructor
    · calc
        Cryptopals.MD4Path55.stepWord left 46 =
            (Cryptopals.MD4WordEncoding55.wordTraceFinal left)[2] :=
              (final_component_two left).symm
        _ = (Cryptopals.MD4WordEncoding55.wordTraceFinal right)[2] :=
          congrArg (fun state : State => state[2]) same
        _ = Cryptopals.MD4Path55.stepWord right 46 := final_component_two right
    · calc
        Cryptopals.MD4Path55.stepWord left 47 =
            (Cryptopals.MD4WordEncoding55.wordTraceFinal left)[1] :=
              (final_component_one left).symm
        _ = (Cryptopals.MD4WordEncoding55.wordTraceFinal right)[1] :=
          congrArg (fun state : State => state[1]) same
        _ = Cryptopals.MD4Path55.stepWord right 47 := final_component_one right
  · rintro ⟨same44, same45, same46, same47⟩
    apply Vector.ext
    intro index within
    have cases : index = 0 ∨ index = 1 ∨ index = 2 ∨ index = 3 := by omega
    rcases cases with rfl | rfl | rfl | rfl
    · simpa only [final_component_zero] using same44
    · simpa only [final_component_one] using same47
    · simpa only [final_component_two] using same46
    · simpa only [final_component_three] using same45

theorem equal_tail_outputs_imply_digest (candidate : WordBlock)
    (same44 : Cryptopals.MD4Path55.stepWord candidate 44 =
      Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock candidate) 44)
    (same45 : Cryptopals.MD4Path55.stepWord candidate 45 =
      Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock candidate) 45)
    (same46 : Cryptopals.MD4Path55.stepWord candidate 46 =
      Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock candidate) 46)
    (same47 : Cryptopals.MD4Path55.stepWord candidate 47 =
      Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock candidate) 47) :
    Cryptopals.MD4.digest
        (Cryptopals.MD4Collision.message candidate.toList) =
      Cryptopals.MD4.digest (Cryptopals.MD4Collision.message
        (Cryptopals.MD4Collision.applyWangDifferential candidate.toList)) := by
  apply Cryptopals.MD4WordEncoding55.equal_word_traces_imply_digest
  exact (equal_final_trace_iff_last_four_outputs candidate
    (Cryptopals.MD4WordEncoding55.differentialBlock candidate)).2
    ⟨same44, same45, same46, same47⟩

end Cryptopals.MD4TailTrace55
