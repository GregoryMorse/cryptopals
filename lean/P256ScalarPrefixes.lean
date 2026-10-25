import P256ScalarRaw
import P256ScalarFlags

set_option autoImplicit false

/-! Every caller prefix and expanded callee accepts bounded raw words.
No per-call range or geometric success assumption is needed here. -/
namespace Cryptopals.P256ScalarPrefixes

open P256CarryLimb P256PointAlgebra

theorem index_after {V : Type*} (ops : P256ScalarAlgebra.Ops V) (scalar : Words) (count : Nat)
    (cursor : P256ScalarSource.Cursor V) (enough : 5 * count + 4 ≤ cursor.index) :
    (P256ScalarSource.loop ops scalar count cursor).index = cursor.index - 5 * count := by
  induction count generalizing cursor with
  | zero => simp only [P256ScalarSource.loop, Nat.mul_zero, Nat.sub_zero]
  | succ count ih =>
      have running : 4 < cursor.index := by omega
      simp only [P256ScalarSource.loop, running, ↓reduceIte]
      rw [ih _ (by simp only; omega)]
      simp only
      omega

theorem caller_prefix (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (scalar : Words)
    (count : Nat) (countBound : count ≤ 50) :
    let cursor := P256ScalarSource.loop (P256ScalarRaw.words table) scalar count
      (P256ScalarSource.initial (P256ScalarRaw.words table) scalar)
    cursor.index = 254 - 5 * count ∧ P256TableRaw.WordBound cursor.state.point ∧ cursor.state.zeroFlag ≤ 31 := by
  have initialBound := P256ScalarSelection.lookup_bound table tableBound
    (P256WindowBooth.booth (P256WindowWords.window scalar 254)).1
  exact ⟨index_after _ scalar count _ (by change 5 * count + 4 ≤ 254; omega),
    P256ScalarRaw.loop_bound table tableBound scalar count _ initialBound,
    P256ScalarFlags.loop_flag_bound _ scalar count _ (le_trans (P256ScalarFlags.source_digit_bounds scalar 254).1 (by decide))⟩

theorem next_window_accesses (count : Nat) (countBound : count < 50) :
    let position := 254 - 5 * (count + 1)
    4 ≤ position ∧ position < 256 ∧ position / 64 < 4 ∧
      (position < 192 → position / 64 + 1 < 4) := by omega

theorem all_step_values (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (point : Point Words)
    (within : P256TableRaw.WordBound point) (magnitude sign zeroFlag : Nat) :
    ∀ value ∈ P256ScalarAlgebra.entries (P256ScalarAlgebra.calculate (P256ScalarRaw.words table) point magnitude sign zeroFlag),
      P256TableRaw.WordBound value := by
  have bounds := P256ScalarRaw.trace_bounds table tableBound point within magnitude sign zeroFlag
  intro value member
  simp only [P256ScalarAlgebra.entries, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with h | h | h | h | h | h | h | h | h | h
  all_goals subst value
  · exact bounds.d1.2
  · exact bounds.d2.2
  · exact bounds.d3.2
  · exact bounds.d4.2
  · exact bounds.d5.2
  · exact bounds.selected.2
  · exact bounds.signed.2
  · exact bounds.added.2
  · exact bounds.kept.2
  · exact bounds.output.2

theorem double_prefix (point : Point Words) (within : P256TableRaw.WordBound point) (count : Nat) :
    ∃ state, P256PointSchedule.run P256RawPointOps.words (P256DoubleProgram.program.take count)
      (P256PointSchedule.initial P256PointPrimitiveAPI.zeros point) = some state ∧
      P256PointScheduleBounds.Bounded bounded state := P256DoublePrefixes.every_word_prefix point within count

theorem add_prefix (left right : Point Words) (leftBound : P256TableRaw.WordBound left)
    (rightBound : P256TableRaw.WordBound right) (count : Nat) :
    ∃ state, P256PointSchedule.run P256RawPointOps.words (P256AddProgram.program.take count)
      (P256AddSource.initial P256PointPrimitiveAPI.zeros left right) = some state ∧
      P256PointScheduleBounds.Bounded bounded state := P256AddCorrect.every_word_prefix left right leftBound rightBound count

theorem negate_prefix (point : Point Words) (within : P256TableRaw.WordBound point) (sign count : Nat) :
    P256StandaloneNegMachine.Bounded (P256StandaloneNegMachine.run sign (P256StandaloneNegProgram.program.take count)
      (P256StandaloneNegRaw.initial point.y)) :=
  P256StandaloneNegMachine.every_prefix sign _ _ count (P256StandaloneNegRaw.initial_bound point.y within.2.1)
    P256StandaloneNegProgram.operands_checked

theorem select_prefix (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (index row count : Nat) :
    P256SelectMachine.Bounded (P256SelectMachine.run table index (P256SelectProgram.body.take count)
      (P256SelectLoop.rows table index row (P256SelectMachine.run table index P256SelectProgram.header P256ScalarSelection.initial))) :=
  P256SelectLoop.row_instruction_prefix table index row count P256ScalarSelection.initial tableBound
    ⟨fun _ => (by decide : 0 < P256SimdLane.vectorRadix), (by decide : 0 < radix),
      (by decide : 0 < radix), fun _ => (by decide : 0 < radix)⟩

theorem move_prefix (left right : Point Words) (leftBound : P256TableRaw.WordBound left)
    (rightBound : P256TableRaw.WordBound right) (condition count : Nat) :
    P256SelectMachine.Bounded (P256MoveMachine.run (P256MoveCorrect.memory left) (P256MoveCorrect.memory right)
      condition (P256MoveProgram.program.take count) P256MoveCorrect.initial) :=
  P256MoveCorrect.every_prefix left right condition count _ leftBound rightBound
    ⟨fun _ => (by decide : 0 < P256SimdLane.vectorRadix), (by decide : 0 < radix),
      (by decide : 0 < radix), fun _ => (by decide : 0 < radix)⟩

end Cryptopals.P256ScalarPrefixes
