import P256CarryLimb
import Mathlib.Data.Nat.ModEq
import Mathlib.Tactic.Linarith

set_option autoImplicit false

/-! Manual big-endian scalar reduction. Each of eight byte bits uses
one shift, addition and at most one subtraction; no division by the
group order occurs in the executable route. -/
namespace Cryptopals.P256ScalarByteReduction

def step (modulus remainder bit : Nat) : Nat :=
  let value := 2 * remainder + bit
  if value < modulus then value else value - modulus

def bytePrefix (modulus : Nat) : Nat → Nat → Nat → Nat
  | _, 0, remainder => remainder
  | byte, count + 1, remainder => step modulus (bytePrefix modulus (byte / 2) count remainder) (byte % 2)

def reduceBytes (modulus : Nat) : List (Fin 256) → Nat → Nat
  | [], remainder => remainder
  | byte :: rest, remainder => reduceBytes modulus rest (bytePrefix modulus byte.val 8 remainder)

def value : List (Fin 256) → Nat → Nat
  | [], accumulator => accumulator
  | byte :: rest, accumulator => value rest (256 * accumulator + byte.val)

theorem step_exact (modulus remainder bit : Nat)
    (within : remainder < modulus) (bitBound : bit < 2) :
    step modulus remainder bit < modulus ∧ step modulus remainder bit = (2 * remainder + bit) % modulus := by
  dsimp only [step]
  split_ifs with below
  · exact ⟨below, (Nat.mod_eq_of_lt below).symm⟩
  · have small : 2 * remainder + bit - modulus < modulus := by omega
    exact ⟨small, by rw [Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt small]⟩

theorem byte_prefix_exact (modulus byte count remainder : Nat)
    (within : remainder < modulus) (byteBound : byte < 2 ^ count) :
    bytePrefix modulus byte count remainder < modulus ∧
      bytePrefix modulus byte count remainder = (2 ^ count * remainder + byte) % modulus := by
  induction count generalizing byte remainder with
  | zero =>
      have zero : byte = 0 := by simp only [pow_zero] at byteBound; omega
      subst byte
      constructor
      · exact within
      · simp only [bytePrefix, pow_zero, one_mul, add_zero, Nat.mod_eq_of_lt within]
  | succ count ih =>
      have smaller : byte / 2 < 2 ^ count := (Nat.div_lt_iff_lt_mul (by decide : 0 < 2)).2 (by simpa only [pow_succ] using byteBound)
      have prefixResult := ih (byte / 2) remainder within smaller
      have result := step_exact modulus _ (byte % 2) prefixResult.1 (Nat.mod_lt _ (by decide))
      refine ⟨result.1, ?_⟩
      change step modulus _ _ = _
      rw [result.2, prefixResult.2]
      calc
        (2 * ((2 ^ count * remainder + byte / 2) % modulus) + byte % 2) % modulus =
            (2 * (2 ^ count * remainder + byte / 2) + byte % 2) % modulus := by simp only [Nat.add_mod, Nat.mul_mod, Nat.mod_mod]
        _ = (2 ^ (count + 1) * remainder + byte) % modulus := by
          congr 1
          rw [pow_succ]
          have division := Nat.mod_add_div byte 2
          nlinarith

theorem value_congruent (modulus : Nat) (bytes : List (Fin 256)) (left right : Nat)
    (same : left ≡ right [MOD modulus]) : value bytes left ≡ value bytes right [MOD modulus] := by
  induction bytes generalizing left right with
  | nil => exact same
  | cons byte rest ih => exact ih _ _ ((same.mul_left 256).add_right byte.val)

theorem bytes_exact (modulus : Nat) (bytes : List (Fin 256)) (remainder : Nat)
    (within : remainder < modulus) :
    reduceBytes modulus bytes remainder < modulus ∧
      reduceBytes modulus bytes remainder = value bytes remainder % modulus := by
  induction bytes generalizing remainder with
  | nil => exact ⟨within, (Nat.mod_eq_of_lt within).symm⟩
  | cons byte rest ih =>
      have prefixResult := byte_prefix_exact modulus byte.val 8 remainder within byte.isLt
      have result := ih _ prefixResult.1
      refine ⟨result.1, result.2.trans ?_⟩
      apply value_congruent
      change bytePrefix modulus byte.val 8 remainder % modulus = (256 * remainder + byte.val) % modulus
      rw [prefixResult.2, Nat.mod_mod]
      rfl

theorem reduced_scalar (modulus : Nat) (bytes : List (Fin 256)) (positive : 0 < modulus) :
    reduceBytes modulus bytes 0 = value bytes 0 % modulus := (bytes_exact modulus bytes 0 positive).2

theorem scalar_width (modulus : Nat) (bytes : List (Fin 256)) (positive : 0 < modulus)
    (within : modulus ≤ P256CarryFault.limbModulus) : reduceBytes modulus bytes 0 < P256CarryFault.limbModulus :=
  lt_of_lt_of_le (bytes_exact modulus bytes 0 positive).1 within

end Cryptopals.P256ScalarByteReduction
