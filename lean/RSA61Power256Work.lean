import RSA61PowerBitWork

set_option autoImplicit false
set_option Elab.async false
set_option exponentiation.threshold 1024

/-! The 256-bit modulus companion to the existing source-shaped modular
power price. This covers the original and replacement RSA moduli in
Challenge 61. The charge is specified schoolbook bit positions, not CPU
time or library `pow` internals. -/
namespace Cryptopals.RSA61Power256Work

open Cryptopals.EuclideanWorkBound
open Cryptopals.RSA61ModMultiplyBitWork
open Cryptopals.RSA61PowerBitWork
open Cryptopals.ModularArithmetic

theorem mod_multiply_price_le_256 (left right modulus : Nat)
    (leftBound : left < 2 ^ 256) (rightBound : right < 2 ^ 256)
    (modulusBound : modulus < 2 ^ 256) :
    modMultiplyPrice left right modulus ≤ 700000 := by
  have leftSize : left.size ≤ 256 := Nat.size_le.mpr leftBound
  have rightSize : right.size ≤ 256 := Nat.size_le.mpr rightBound
  have productBound : left * right < 2 ^ 512 := by
    calc
      left * right ≤ left * 2 ^ 256 :=
        Nat.mul_le_mul_left left rightBound.le
      _ < 2 ^ 256 * 2 ^ 256 :=
        Nat.mul_lt_mul_of_pos_right leftBound (by positivity)
      _ = 2 ^ 512 := by rw [← pow_add]
  have productSize : (left * right).size ≤ 512 :=
    Nat.size_le.mpr productBound
  have modulusSize : modulus.size ≤ 256 :=
    Nat.size_le.mpr modulusBound
  unfold modMultiplyPrice divisionCharge
  nlinarith

theorem division_price_le_512_256 (left modulus : Nat)
    (leftBound : left < 2 ^ 512) (modulusBound : modulus < 2 ^ 256) :
    divisionCharge left modulus ≤ 600000 := by
  have leftSize : left.size ≤ 512 := Nat.size_le.mpr leftBound
  have modulusSize : modulus.size ≤ 256 := Nat.size_le.mpr modulusBound
  unfold divisionCharge
  nlinarith

theorem division_price_one_le_256 (modulus : Nat)
    (modulusBound : modulus < 2 ^ 256) :
    divisionCharge 1 modulus ≤ 100000 := by
  have modulusSize : modulus.size ≤ 256 :=
    Nat.size_le.mpr modulusBound
  unfold divisionCharge
  norm_num at *
  nlinarith

theorem bit_counted_cost_le_rounds_256 (base exponent modulus : Nat)
    (positive : 0 < modulus)
    (baseBound : base < 2 ^ 512)
    (modulusBound : modulus < 2 ^ 256) :
    (bitCountedPower base exponent modulus).2 ≤
      GroupEntry.rounds exponent * 2100000 + 101000 := by
  induction exponent using Nat.strongRecOn with
  | ind exponent ih =>
      by_cases zero : exponent = 0
      · subst exponent
        have start := division_price_one_le_256 modulus modulusBound
        rw [bitCountedPower, GroupEntry.rounds]
        simp only [dite_true, Nat.zero_mul, Nat.zero_add]
        omega
      · have halfCost := ih (exponent / 2) (by omega)
        have halfReduced :
            (bitCountedPower base (exponent / 2) modulus).1 < modulus := by
          rw [bit_counted_value]
          exact powMod_bound base (exponent / 2) modulus positive
        have halfBound := halfReduced.trans modulusBound
        have squareReduced :
            (bitCountedPower base (exponent / 2) modulus).1 *
              (bitCountedPower base (exponent / 2) modulus).1 % modulus < modulus :=
          Nat.mod_lt _ positive
        have squareBound := squareReduced.trans modulusBound
        have baseReduced : base % modulus < modulus := Nat.mod_lt _ positive
        have baseModBound := baseReduced.trans modulusBound
        have squarePrice := mod_multiply_price_le_256
          (bitCountedPower base (exponent / 2) modulus).1
          (bitCountedPower base (exponent / 2) modulus).1 modulus
          halfBound halfBound modulusBound
        have oddPrice := mod_multiply_price_le_256
          ((bitCountedPower base (exponent / 2) modulus).1 *
            (bitCountedPower base (exponent / 2) modulus).1 % modulus)
          (base % modulus) modulus squareBound baseModBound modulusBound
        have basePrice := division_price_le_512_256 base modulus
          baseBound modulusBound
        rw [bitCountedPower, GroupEntry.rounds]
        simp only [zero, ↓reduceDIte]
        split <;> omega

theorem bit_counted_cost_le_256 (base exponent modulus : Nat)
    (positive : 0 < modulus)
    (baseBound : base < 2 ^ 512)
    (exponentBound : exponent < 2 ^ 256)
    (modulusBound : modulus < 2 ^ 256) :
    (bitCountedPower base exponent modulus).2 ≤ 538000000 := by
  have work := bit_counted_cost_le_rounds_256 base exponent modulus
    positive baseBound modulusBound
  have rounds : GroupEntry.rounds exponent ≤ 256 := by
    by_cases zero : exponent = 0
    · subst exponent
      simp [GroupEntry.rounds]
    · rw [GroupEntry.positive_rounds exponent (Nat.pos_of_ne_zero zero)]
      have log := (Nat.log2_lt zero).mpr exponentBound
      omega
  omega

end Cryptopals.RSA61Power256Work
