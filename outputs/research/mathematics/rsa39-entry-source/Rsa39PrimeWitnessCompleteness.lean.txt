import Rsa39MillerRabinSource
import Mathlib.FieldTheory.Finite.Basic

/-!
For a prime modulus the Miller–Rabin strong test has no false rejection.
This file separates the general square-chain argument in an integral domain
from Fermat's theorem and the source's modular arithmetic.
-/

namespace Cryptopals.Rsa39PrimeWitnessCompleteness

open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.ModularArithmetic

/-- In an integral domain, a repeated-square chain that ends at one either
started at one or encountered negative one strictly before its final step. -/
theorem square_chain_hits_neg_one
    {R : Type*} [CommRing R] [IsDomain R]
    (value : R) (steps : Nat)
    (hFinal : value ^ (2^steps) = 1) :
    value = 1 ∨
      ∃ count : Nat, count < steps ∧ value ^ (2^count) = -1 := by
  induction steps with
  | zero =>
      left
      simpa using hFinal
  | succ steps ih =>
      have hSquare : (value ^ (2^steps)) ^ 2 = 1 := by
        simpa only [pow_succ, pow_mul] using hFinal
      rcases sq_eq_one_iff.mp hSquare with hOne | hMinus
      · rcases ih hOne with hInitial | ⟨count, hCount, hHit⟩
        · exact Or.inl hInitial
        · exact Or.inr ⟨count, Nat.lt_succ_of_lt hCount, hHit⟩
      · exact Or.inr ⟨steps, Nat.lt_succ_self steps, hMinus⟩

/-- Convert the manual modular exponentiation result into its residue-field
meaning without treating a library modular-power function as an oracle. -/
theorem powMod_eq_iff_zmod
    (modulus basis exponent target : Nat)
    (hTarget : target < modulus) :
    powMod basis exponent modulus = target ↔
      (basis : ZMod modulus) ^ exponent = (target : ZMod modulus) := by
  have : NeZero modulus := ⟨by omega⟩
  have hValue : ((basis : ZMod modulus) ^ exponent).val =
      powMod basis exponent modulus := by
    rw [← Nat.cast_pow, ZMod.val_natCast, powMod_eq]
  have hTargetValue : (target : ZMod modulus).val = target :=
    ZMod.val_natCast_of_lt hTarget
  constructor
  · intro h
    apply ZMod.val_injective
    rw [hValue, hTargetValue, h]
  · intro h
    have hValues := congrArg ZMod.val h
    rwa [hValue, hTargetValue] at hValues

theorem cast_modulus_minus_one (modulus : Nat) (hPositive : 0 < modulus) :
    ((modulus - 1 : Nat) : ZMod modulus) = -1 := by
  calc
    ((modulus - 1 : Nat) : ZMod modulus) =
        (modulus : ZMod modulus) - 1 := by
      rw [Nat.cast_sub (by omega : 1 ≤ modulus)]
      simp
    _ = -1 := by simp

theorem strongPass_of_prime
    (modulus basis : Nat) (hPrime : Nat.Prime modulus)
    (hLower : 1 ≤ basis) (hUpper : basis ≤ modulus - 1) :
    strongPass modulus basis := by
  have : Fact (Nat.Prime modulus) := ⟨hPrime⟩
  have hModulus : 0 < modulus := hPrime.pos
  have hBasisLt : basis < modulus := by omega
  have hBasisNonzero : (basis : ZMod modulus) ≠ 0 := by
    intro hZero
    have hValue := congrArg ZMod.val hZero
    simp only [ZMod.val_natCast, ZMod.val_zero] at hValue
    have hMod : basis % modulus = basis := Nat.mod_eq_of_lt hBasisLt
    omega
  have hFermat : (basis : ZMod modulus) ^ (modulus - 1) = 1 :=
    ZMod.pow_card_sub_one_eq_one hBasisNonzero
  let parts := splitTwos (modulus - 1)
  have hFactor : modulus - 1 = parts.1 * 2^parts.2 :=
    splitTwos_factor (modulus - 1)
  have hFinal :
      ((basis : ZMod modulus) ^ parts.1) ^ (2^parts.2) = 1 := by
    rw [← pow_mul, ← hFactor]
    exact hFermat
  rcases square_chain_hits_neg_one
    ((basis : ZMod modulus) ^ parts.1) parts.2 hFinal with
    hOne | ⟨count, hCount, hMinus⟩
  · exact Or.inl ((powMod_eq_iff_zmod modulus basis parts.1 1
      (by omega)).2 (by simpa using hOne))
  · refine Or.inr ⟨count, hCount, ?_⟩
    apply (powMod_eq_iff_zmod modulus basis
      (parts.1 * 2^count) (modulus - 1) (by omega)).2
    rw [pow_mul, cast_modulus_minus_one modulus hModulus]
    exact hMinus

theorem witnessPass_of_prime
    (modulus basis : Nat) (hPrime : Nat.Prime modulus)
    (hOdd : modulus % 2 = 1)
    (hLower : 1 ≤ basis) (hUpper : basis ≤ modulus - 1) :
    witnessPass modulus basis = true := by
  exact (witnessPass_iff_strongPass modulus basis
    (by have := hPrime.two_le; omega) hOdd hLower hUpper).2
      (strongPass_of_prime modulus basis hPrime hLower hUpper)

end Cryptopals.Rsa39PrimeWitnessCompleteness
