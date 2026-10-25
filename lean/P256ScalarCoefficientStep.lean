import P256ScalarHorner
import P256ScalarFlags

set_option autoImplicit false

/-! Coefficients follow the actual copies, with the source's OR flag.
The zero-flag invariant, rather than a hypothetical unconditional adder,
justifies replacing those copies by the signed Horner recurrence. -/
namespace Cryptopals.P256ScalarCoefficientStep

open P256CarryLimb P256ScalarAlgebra P256ScalarSource

def ops : Ops Int :=
  ⟨fun n => n + n, (· + ·), fun n => (n : Int),
    fun n sign => if sign % radix = 0 then n else -n,
    fun left right condition => if condition % P256SimdLane.laneRadix = 0 then right else left⟩

def ZeroMeaning (state : State Int) : Prop := state.zeroFlag = 0 → state.point = 0

def signed (magnitude sign : Nat) : Int := if sign = 0 then (magnitude : Int) else -(magnitude : Int)

theorem trace_output (point : Int) (magnitude sign zeroFlag : Nat)
    (magnitudeBound : magnitude ≤ 16) (signBound : sign ≤ 1) (zeroBound : zeroFlag ≤ 31) :
    (calculate ops point magnitude sign zeroFlag).output =
      if zeroFlag = 0 then signed magnitude sign else
        if magnitude = 0 then 32 * point else 32 * point + signed magnitude sign := by
  obtain ⟨magnitudeWidth, signWidth, zeroWidth⟩ := P256ScalarFlags.control_widths magnitude sign zeroFlag magnitudeBound signBound zeroBound
  simp only [calculate, ops, Nat.mod_eq_of_lt magnitudeWidth, Nat.mod_eq_of_lt signWidth,
    Nat.mod_eq_of_lt zeroWidth, signed]
  split_ifs <;> ring

theorem signed_zero (sign : Nat) : signed 0 sign = 0 := by simp [signed]

theorem digit_signed (window : Nat) (within : window < 64) :
    signed (P256WindowBooth.booth window).1 (P256WindowBooth.booth window).2 = P256Booth.signedWindow window :=
  P256WindowBooth.signed_exact window within

theorem step_point (state : State Int) (window : Nat) (updateZero : Bool)
    (zeroMeaning : ZeroMeaning state) (flagBound : state.zeroFlag ≤ 31) (windowBound : window < 64) :
    (step ops state window updateZero).point = 32 * state.point + P256Booth.signedWindow window := by
  obtain ⟨magnitudeBound, signBound⟩ := P256WindowBooth.booth_bounds window windowBound
  rw [step, stepTrace, trace_output _ _ _ _ magnitudeBound signBound flagBound]
  rw [← digit_signed window windowBound]
  by_cases zeroFlag : state.zeroFlag = 0
  · rw [ite_eq_left zeroFlag, zeroMeaning zeroFlag, mul_zero, zero_add]
  · rw [ite_eq_right zeroFlag]
    by_cases zeroMagnitude : (P256WindowBooth.booth window).1 = 0
    · simp only [zeroMagnitude, ↓reduceIte, signed_zero, add_zero]
    · simp only [zeroMagnitude, ↓reduceIte]

theorem step_zero_meaning (state : State Int) (window : Nat)
    (zeroMeaning : ZeroMeaning state) (flagBound : state.zeroFlag ≤ 31) (windowBound : window < 64) :
    ZeroMeaning (step ops state window true) := by
  intro afterZero
  have flags : state.zeroFlag = 0 ∧ (P256WindowBooth.booth window).1 = 0 := by
    exact P256ScalarFlags.or_zero _ _ |>.1 afterZero
  rw [step_point state window true zeroMeaning flagBound windowBound, zeroMeaning flags.1,
    ← digit_signed window windowBound, flags.2, signed_zero, mul_zero, zero_add]

theorem initial_zero_meaning (scalar : Words) : ZeroMeaning (initial ops scalar).state := by
  intro zeroFlag
  change ((P256WindowBooth.booth (P256WindowWords.window scalar 254)).1 : Int) = 0
  exact_mod_cast zeroFlag

end Cryptopals.P256ScalarCoefficientStep
