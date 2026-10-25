import P256ScalarRaw

set_option autoImplicit false
set_option maxRecDepth 4096

/-! Scalar zero through the actual raw caller, including work that the
second conditional move bypasses. No double/add zero behavior is assumed. -/
namespace Cryptopals.P256ScalarZero

open P256CarryLimb P256PointAlgebra

def zeroScalar : Words := ⟨0, 0, 0, 0⟩

theorem zero_words (index : Nat) : P256WindowWords.wordAt zeroScalar index = 0 := by
  unfold P256WindowWords.wordAt
  split <;> rfl

theorem zero_window (index : Nat) : P256WindowWords.window zeroScalar index = 0 := by
  simp [P256WindowWords.window, zero_words, P256WindowArithmetic.cross, P256WindowArithmetic.mask6,
    P256WindowArithmetic.right, P256WindowArithmetic.left]

theorem zero_digit : P256WindowBooth.booth 0 = (0, 0) := by decide

theorem zero_step (table : List (Point Nat)) (state : P256ScalarSource.State (Point Nat))
    (flag : state.zeroFlag = 0) (updateZero : Bool) :
    P256ScalarSource.step (P256ScalarRaw.integers table) state 0 updateZero = ⟨P256ScalarSelection.zero, 0⟩ := by
  cases updateZero <;> simp [P256ScalarSource.step, P256ScalarSource.stepTrace, zero_digit,
    P256ScalarAlgebra.calculate, P256ScalarRaw.integers, flag, P256ScalarSelection.raw_zero,
    P256ScalarRaw.signedIntegers, P256ScalarSelection.zero, P256StandaloneNegRaw.value]

theorem zero_loop (table : List (Point Nat)) (fuel : Nat) (cursor : P256ScalarSource.Cursor (Point Nat))
    (state : cursor.state = ⟨P256ScalarSelection.zero, 0⟩) :
    (P256ScalarSource.loop (P256ScalarRaw.integers table) zeroScalar fuel cursor).state = ⟨P256ScalarSelection.zero, 0⟩ := by
  induction fuel generalizing cursor with
  | zero => exact state
  | succ fuel ih =>
      simp only [P256ScalarSource.loop]
      split_ifs
      · apply ih
        simp only [zero_window]
        exact zero_step table cursor.state (by rw [state]) true
      · exact state

theorem complete_integer_zero (table : List (Point Nat)) :
    P256ScalarSource.compute (P256ScalarRaw.integers table) zeroScalar = ⟨P256ScalarSelection.zero, 0⟩ := by
  have initialZero : (P256ScalarSource.initial (P256ScalarRaw.integers table) zeroScalar).state = ⟨P256ScalarSelection.zero, 0⟩ := by
    simp [P256ScalarSource.initial, zero_window, zero_digit, P256ScalarRaw.integers, P256ScalarSelection.raw_zero]
  have loopZero := zero_loop table 50 _ initialZero
  rw [P256ScalarSource.compute, P256ScalarSource.finish]
  have low : P256WindowArithmetic.mask6 (P256WindowArithmetic.left zeroScalar.w0 1) = 0 := by decide
  rw [low]
  exact zero_step table _ (congrArg P256ScalarSource.State.zeroFlag loopZero) false

theorem complete_raw_zero (input : Point Words) (within : P256TableRaw.WordBound input) :
    ∃ output, P256ScalarRaw.runWords input zeroScalar = some output ∧ P256TableRaw.WordBound output ∧
      P256RawPointOps.packed output = P256ScalarSelection.zero := by
  obtain ⟨output, done, bounds, raw⟩ := P256ScalarRaw.complete_source_return input zeroScalar within
  refine ⟨output, done, bounds, ?_⟩
  rw [raw, P256ScalarRaw.runIntegers, complete_integer_zero]

end Cryptopals.P256ScalarZero
