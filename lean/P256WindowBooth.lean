import P256WindowWords

set_option autoImplicit false

/-! The literal uint64 boothW5 arithmetic, including unsigned subtraction,
complement, bit masks, and its two returned integers. -/
namespace Cryptopals.P256WindowBooth

open P256CarryLimb P256WindowArithmetic P256WindowWords

def complement (value : Nat) : Nat := Nat.xor (radix - 1) value
def uintSub (left right : Nat) : Nat := (left + radix - right) % radix

def booth (input : Nat) : Nat × Nat :=
  let sign := complement (uintSub (input / 32) 1)
  let difference := uintSub 63 input
  let selected := Nat.lor (Nat.land difference sign) (Nat.land input (complement sign))
  (selected / 2 + Nat.land selected 1, Nat.land sign 1)

set_option maxRecDepth 2048 in
theorem booth_exact (input : Nat) (within : input < 64) :
    booth input = (if input < 32 then (input + 1) / 2 else (64 - input) / 2,
      if input < 32 then 0 else 1) := by
  interval_cases input <;> decide

theorem booth_bounds (input : Nat) (within : input < 64) :
    (booth input).1 ≤ 16 ∧ (booth input).2 ≤ 1 := by
  rw [booth_exact input within]
  split_ifs <;> omega

def signed (result : Nat × Nat) : Int := if result.2 = 0 then (result.1 : Int) else -(result.1 : Int)

theorem signed_exact (input : Nat) (within : input < 64) :
    signed (booth input) = P256Booth.signedWindow input := by
  rw [booth_exact input within]
  unfold signed P256Booth.signedWindow
  split_ifs <;> simp_all

theorem source_signed (words : Words) (within : bounded words) (index : Nat) (indexBound : index ≤ 50) :
    signed (booth (window words (5 * index + 4))) = P256Booth.signedWindow (P256Booth.sourceWindow (pack words) index) := by
  rw [source_window words within index indexBound]
  exact signed_exact _ (Nat.mod_lt _ (by decide))

theorem top_sign_zero (words : Words) (within : bounded words) : (booth (window words 254)).2 = 0 := by
  have small := top_no_sign words within
  rw [booth_exact _ (by omega)]
  simp [show window words 254 < 32 by omega]

theorem final_signed (words : Words) (within : bounded words) :
    signed (booth (mask6 (left words.w0 1))) = P256Booth.signedWindow ((2 * pack words) % 64) := by
  rw [final_low words within]
  exact signed_exact _ (Nat.mod_lt _ (by decide))

end Cryptopals.P256WindowBooth
