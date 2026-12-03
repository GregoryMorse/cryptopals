import RSA61ModMultiplyBitWork
import GroupEntry

set_option autoImplicit false
set_option Elab.async false

/-! Counted bit-position companion to binary modular power. The value
follows the exact source recurrence; the price charges every modular
multiply/reduce and base reduction, including the zero-exponent branch. -/
namespace Cryptopals.RSA61PowerBitWork

open EuclideanWorkBound
open RSA61ModMultiplyBitWork
open ModularArithmetic

def bitCountedPower (base exponent modulus : Nat) : Nat × Nat :=
  if zero : exponent = 0 then
    (1 % modulus, divisionCharge 1 modulus + 1)
  else
    let half := bitCountedPower base (exponent / 2) modulus
    let square := half.1 * half.1 % modulus
    let squarePrice := modMultiplyPrice half.1 half.1 modulus
    if exponent % 2 = 0 then
      (square, half.2 + squarePrice + 1)
    else
      (square * (base % modulus) % modulus,
        half.2 + squarePrice + divisionCharge base modulus +
          modMultiplyPrice square (base % modulus) modulus + 1)
termination_by exponent
decreasing_by omega

theorem bit_counted_value (base exponent modulus : Nat) :
    (bitCountedPower base exponent modulus).1 = powMod base exponent modulus := by
  induction exponent using Nat.strongRecOn with
  | ind exponent ih =>
      by_cases zero : exponent = 0
      · subst exponent
        simp [bitCountedPower, powMod]
      · have half := ih (exponent / 2) (by omega)
        rw [bitCountedPower, powMod]
        simp only [zero, ↓reduceDIte]
        split <;> simp only [half]

theorem bit_counted_matches_source (base exponent modulus : Nat) :
    (bitCountedPower base exponent modulus).1 =
      (GroupEntry.countedPower base exponent modulus).1 := by
  rw [bit_counted_value, GroupEntry.counted_value]

theorem division_price_le_128 (left modulus : Nat)
    (leftBound : left < 2 ^ 128) (modulusBound : modulus < 2 ^ 128) :
    divisionCharge left modulus ≤ 66049 := by
  exact (division_charge_bound left modulus 128 leftBound modulusBound).trans
    (by norm_num)

theorem division_price_le_256_128 (left modulus : Nat)
    (leftBound : left < 2 ^ 256) (modulusBound : modulus < 2 ^ 128) :
    divisionCharge left modulus ≤ 148225 := by
  have leftSize : left.size ≤ 256 := Nat.size_le.mpr leftBound
  have modulusSize : modulus.size ≤ 128 := Nat.size_le.mpr modulusBound
  unfold divisionCharge
  nlinarith

theorem bit_counted_cost_le_rounds (base exponent modulus : Nat)
    (positive : 0 < modulus)
    (baseBound : base < 2 ^ 256) (modulusBound : modulus < 2 ^ 128) :
    (bitCountedPower base exponent modulus).2 ≤
      GroupEntry.rounds exponent * 1000000 + 100000 := by
  induction exponent using Nat.strongRecOn with
  | ind exponent ih =>
      by_cases zero : exponent = 0
      · subst exponent
        have oneBound : 1 < 2 ^ 128 := by norm_num
        have start := division_price_le_128 1 modulus oneBound modulusBound
        rw [bitCountedPower, GroupEntry.rounds]
        simp only [dite_true, Nat.zero_mul, Nat.zero_add]
        omega
      · have halfCost := ih (exponent / 2) (by omega)
        have halfReduced : (bitCountedPower base (exponent / 2) modulus).1 < modulus := by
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
        have squarePrice := mod_multiply_price_le_128
          (bitCountedPower base (exponent / 2) modulus).1
          (bitCountedPower base (exponent / 2) modulus).1 modulus
          halfBound halfBound modulusBound
        have oddPrice := mod_multiply_price_le_128
          ((bitCountedPower base (exponent / 2) modulus).1 *
            (bitCountedPower base (exponent / 2) modulus).1 % modulus)
          (base % modulus) modulus squareBound baseModBound modulusBound
        have basePrice := division_price_le_256_128 base modulus baseBound modulusBound
        rw [bitCountedPower, GroupEntry.rounds]
        simp only [zero, ↓reduceDIte]
        split <;> omega

theorem bit_counted_cost_le_128 (base exponent modulus : Nat)
    (positive : 0 < modulus) (baseBound : base < 2 ^ 256)
    (exponentBound : exponent < 2 ^ 128)
    (modulusBound : modulus < 2 ^ 128) :
    (bitCountedPower base exponent modulus).2 ≤ 128100000 := by
  have work := bit_counted_cost_le_rounds base exponent modulus
    positive baseBound modulusBound
  have rounds : GroupEntry.rounds exponent ≤ 128 := by
    by_cases zero : exponent = 0
    · subst exponent
      simp [GroupEntry.rounds]
    · rw [GroupEntry.positive_rounds exponent (Nat.pos_of_ne_zero zero)]
      have log := (Nat.log2_lt zero).mpr exponentBound
      omega
  omega

end Cryptopals.RSA61PowerBitWork
