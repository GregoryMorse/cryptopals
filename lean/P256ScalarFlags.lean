import P256ScalarSource
import P256SimdLane

set_option autoImplicit false
set_option maxRecDepth 8192

/-! Actual caller-width controls and exact inclusive-zero history. -/
namespace Cryptopals.P256ScalarFlags

open P256CarryLimb P256ScalarAlgebra P256ScalarSource

theorem or_bound (previous magnitude : Nat) (previousBound : previous ≤ 31) (magnitudeBound : magnitude ≤ 16) :
    Nat.lor previous magnitude ≤ 31 := by
  have bound := Nat.or_lt_two_pow (n := 5) (x := previous) (y := magnitude) (by omega) (by omega)
  change previous ||| magnitude ≤ 31
  omega

theorem or_zero (previous magnitude : Nat) : Nat.lor previous magnitude = 0 ↔ previous = 0 ∧ magnitude = 0 := Nat.or_eq_zero_iff

theorem source_window_bound (scalar : Words) (position : Nat) : P256WindowWords.window scalar position < 64 := by
  unfold P256WindowWords.window
  split_ifs
  · exact P256WindowArithmetic.mask_bound _
  · exact P256WindowArithmetic.mask_bound _

theorem source_digit_bounds (scalar : Words) (position : Nat) :
    (P256WindowBooth.booth (P256WindowWords.window scalar position)).1 ≤ 16 ∧
      (P256WindowBooth.booth (P256WindowWords.window scalar position)).2 ≤ 1 :=
  P256WindowBooth.booth_bounds _ (source_window_bound scalar position)

theorem control_widths (magnitude sign zeroFlag : Nat) (magnitudeBound : magnitude ≤ 16) (signBound : sign ≤ 1) (zeroBound : zeroFlag ≤ 31) :
    magnitude < P256SimdLane.laneRadix ∧ sign < radix ∧ zeroFlag < P256SimdLane.laneRadix := by
  unfold P256SimdLane.laneRadix radix
  omega

theorem step_flag_bound {V : Type*} (ops : Ops V) (state : State V) (window : Nat) (updateZero : Bool)
    (within : state.zeroFlag ≤ 31) (windowBound : window < 64) : (step ops state window updateZero).zeroFlag ≤ 31 := by
  unfold step
  cases updateZero
  · exact within
  · exact or_bound state.zeroFlag _ within (P256WindowBooth.booth_bounds window windowBound).1

theorem loop_flag_bound {V : Type*} (ops : Ops V) (scalar : Words) (fuel : Nat) (cursor : Cursor V)
    (within : cursor.state.zeroFlag ≤ 31) : (loop ops scalar fuel cursor).state.zeroFlag ≤ 31 := by
  induction fuel generalizing cursor with
  | zero => exact within
  | succ fuel ih =>
      simp only [loop]
      split_ifs
      · exact ih _ (step_flag_bound ops cursor.state _ true within (source_window_bound scalar _))
      · exact within

theorem complete_flag_bound {V : Type*} (ops : Ops V) (scalar : Words) : (compute ops scalar).zeroFlag ≤ 31 := by
  exact step_flag_bound ops _ _ false
    (loop_flag_bound ops scalar 50 _ (by exact le_trans (source_digit_bounds scalar 254).1 (by decide)))
    (P256WindowArithmetic.mask_bound _)

def magnitudes (scalar : Words) : Nat → Nat → List Nat
  | 0, _ => []
  | fuel + 1, index => if 4 < index then
      (P256WindowBooth.booth (P256WindowWords.window scalar (index - 5))).1 :: magnitudes scalar fuel (index - 5)
    else []

theorem fold_zero (digits : List Nat) (previous : Nat) :
    digits.foldl Nat.lor previous = 0 ↔ previous = 0 ∧ ∀ digit ∈ digits, digit = 0 := by
  induction digits generalizing previous with
  | nil => simp
  | cons digit rest ih => simp only [List.foldl_cons, ih, or_zero, List.mem_cons, forall_eq_or_imp]; tauto

theorem loop_history {V : Type*} (ops : Ops V) (scalar : Words) (fuel : Nat) (cursor : Cursor V) :
    (loop ops scalar fuel cursor).state.zeroFlag = (magnitudes scalar fuel cursor.index).foldl Nat.lor cursor.state.zeroFlag := by
  induction fuel generalizing cursor with
  | zero => rfl
  | succ fuel ih =>
      simp only [loop, magnitudes]
      split_ifs
      · rw [ih]
        rfl
      · rfl

theorem finish_flag {V : Type*} (ops : Ops V) (scalar : Words) (cursor : Cursor V) :
    (finish ops scalar cursor).zeroFlag = cursor.state.zeroFlag := rfl

theorem complete_zero_history {V : Type*} (ops : Ops V) (scalar : Words) :
    (compute ops scalar).zeroFlag = 0 ↔
      (P256WindowBooth.booth (P256WindowWords.window scalar 254)).1 = 0 ∧
        ∀ digit ∈ magnitudes scalar 50 254, digit = 0 := by
  rw [compute, finish_flag, loop_history, fold_zero]
  rfl

end Cryptopals.P256ScalarFlags
