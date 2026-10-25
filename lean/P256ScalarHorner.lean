import P256Booth

set_option autoImplicit false

/-! High-to-low Horner evaluation of the exact overlapping signed digits.
This bridges the source's order to the proved low-to-high expansion. -/
namespace Cryptopals.P256ScalarHorner

def digit (shifted index : Nat) : Int := P256Booth.signedWindow (shifted / 32 ^ index % 64)

theorem digit_zero (shifted : Nat) : digit shifted 0 = P256Booth.signedWindow (shifted % 64) := by simp [digit]

def horner (shifted : Nat) : Nat → Int → Int
  | 0, accumulator => accumulator
  | count + 1, accumulator => horner shifted count (32 * accumulator + digit shifted count)

def middle (shifted : Nat) : Nat → Int → Int
  | 0, accumulator => accumulator
  | count + 1, accumulator => middle shifted count (32 * accumulator + digit shifted (count + 1))

theorem divided_digit (shifted index : Nat) : digit (shifted / 32) index = digit shifted (index + 1) := by
  simp only [digit, Nat.div_div_eq_div_mul, pow_succ, Nat.mul_comm]

theorem recoded_snoc (shifted count : Nat) :
    P256Booth.shiftedRecoded shifted (count + 1) =
      P256Booth.shiftedRecoded shifted count + (32 : Int) ^ count * digit shifted count := by
  induction count generalizing shifted with
  | zero => simp [P256Booth.shiftedRecoded, digit]
  | succ count ih =>
      rw [P256Booth.shiftedRecoded, ih, divided_digit]
      rw [P256Booth.shiftedRecoded]
      ring

theorem horner_eq (shifted count : Nat) (accumulator : Int) :
    horner shifted count accumulator = (32 : Int) ^ count * accumulator + P256Booth.shiftedRecoded shifted count := by
  induction count generalizing accumulator with
  | zero => simp [horner, P256Booth.shiftedRecoded]
  | succ count ih =>
      rw [horner, ih, recoded_snoc]
      ring

theorem final_after_middle (shifted count : Nat) (accumulator : Int) :
    32 * middle shifted count accumulator + digit shifted 0 = horner shifted (count + 1) accumulator := by
  induction count generalizing accumulator with
  | zero => rfl
  | succ count ih => exact ih (32 * accumulator + digit shifted (count + 1))

theorem complete_horner (scalar : Nat) (within : scalar < 2 ^ 256) : horner (2 * scalar) 52 0 = (scalar : Int) := by
  rw [horner_eq, mul_zero, zero_add, P256Booth.shiftedRecoded_256 scalar within]

end Cryptopals.P256ScalarHorner
