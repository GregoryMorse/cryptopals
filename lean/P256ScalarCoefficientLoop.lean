import P256ScalarCoefficientStep

set_option autoImplicit false
set_option maxRecDepth 8192

/-! Actual source positions, every coefficient prefix and the complete
52-digit identity for every accepted unsigned scalar. -/
namespace Cryptopals.P256ScalarCoefficientLoop

open P256CarryLimb P256ScalarSource P256ScalarCoefficientStep

theorem source_digit (scalar : Words) (within : bounded scalar) (index : Nat) (small : index ≤ 50) :
    P256Booth.signedWindow (P256WindowWords.window scalar (5 * index + 4)) =
      P256ScalarHorner.digit (2 * pack scalar) (index + 1) := by
  rw [P256WindowWords.source_window scalar within index small, P256Booth.sourceWindow_eq_shifted]
  rfl

theorem initial_digit (scalar : Words) (within : bounded scalar) :
    (initial ops scalar).state.point = P256ScalarHorner.digit (2 * pack scalar) 51 := by
  have signed := P256WindowBooth.signed_exact (P256WindowWords.window scalar 254)
    (P256ScalarFlags.source_window_bound scalar 254)
  rw [P256WindowBooth.signed, P256WindowBooth.top_sign_zero scalar within] at signed
  simp only [↓reduceIte] at signed
  exact signed.trans (source_digit scalar within 50 (by decide))

theorem loop_zero_meaning (scalar : Words) (count : Nat) (cursor : Cursor Int)
    (flagBound : cursor.state.zeroFlag ≤ 31) (zeroMeaning : ZeroMeaning cursor.state) :
    ZeroMeaning (loop ops scalar count cursor).state := by
  induction count generalizing cursor with
  | zero => exact zeroMeaning
  | succ count ih =>
      simp only [loop]
      split_ifs
      · exact ih _
          (P256ScalarFlags.step_flag_bound ops cursor.state _ true flagBound (P256ScalarFlags.source_window_bound scalar _))
          (step_zero_meaning cursor.state _ zeroMeaning flagBound (P256ScalarFlags.source_window_bound scalar _))
      · exact zeroMeaning

theorem loop_middle (scalar : Words) (within : bounded scalar) (count : Nat) (small : count ≤ 50)
    (cursor : Cursor Int) (index : cursor.index = 5 * count + 4)
    (flagBound : cursor.state.zeroFlag ≤ 31) (zeroMeaning : ZeroMeaning cursor.state) :
    (loop ops scalar count cursor).state.point = P256ScalarHorner.middle (2 * pack scalar) count cursor.state.point := by
  induction count generalizing cursor with
  | zero => rfl
  | succ count ih =>
      have running : 4 < cursor.index := by omega
      have nextIndex : cursor.index - 5 = 5 * count + 4 := by omega
      have windowBound := P256ScalarFlags.source_window_bound scalar (cursor.index - 5)
      rw [loop, ite_eq_left running]
      rw [ih (by omega) _ nextIndex
        (P256ScalarFlags.step_flag_bound ops cursor.state _ true flagBound windowBound)
        (step_zero_meaning cursor.state _ zeroMeaning flagBound windowBound)]
      rw [P256ScalarHorner.middle]
      apply congrArg (P256ScalarHorner.middle (2 * pack scalar) count)
      rw [step_point cursor.state _ true zeroMeaning flagBound windowBound, nextIndex,
        source_digit scalar within count (by omega)]

theorem complete_coefficient (scalar : Words) (within : bounded scalar) :
    (compute ops scalar).point = (pack scalar : Int) := by
  have initialBound : (initial ops scalar).state.zeroFlag ≤ 31 :=
    le_trans (P256ScalarFlags.source_digit_bounds scalar 254).1 (by decide)
  have loopBound := P256ScalarFlags.loop_flag_bound ops scalar 50 (initial ops scalar) initialBound
  have loopMeaning := loop_zero_meaning scalar 50 (initial ops scalar) initialBound (initial_zero_meaning scalar)
  rw [compute, finish, step_point _ _ false loopMeaning loopBound (P256WindowArithmetic.mask_bound _)]
  rw [loop_middle scalar within 50 (by decide) (initial ops scalar) rfl initialBound (initial_zero_meaning scalar),
    P256WindowWords.final_low scalar within]
  rw [← P256ScalarHorner.digit_zero]
  rw [P256ScalarHorner.final_after_middle, initial_digit scalar within]
  have top : P256ScalarHorner.horner (2 * pack scalar) 52 0 =
      P256ScalarHorner.horner (2 * pack scalar) 51 (P256ScalarHorner.digit (2 * pack scalar) 51) := by
    rw [P256ScalarHorner.horner, mul_zero, zero_add]
  rw [← top, P256ScalarHorner.complete_horner _ (P256WindowWords.packed_bound scalar within)]

end Cryptopals.P256ScalarCoefficientLoop
