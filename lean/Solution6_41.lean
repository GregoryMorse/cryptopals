import Solution5_40

set_option autoImplicit false

namespace Cryptopals.RSABlinding
open Cryptopals.ModularArithmetic Cryptopals.RSABroadcast

def blind (ciphertext multiplier exponent modulus : Nat) :=
  ciphertext * powMod multiplier exponent modulus % modulus

theorem blinded_decryption (ciphertext multiplier exponent privateExponent modulus message : Nat)
    (original : powMod ciphertext privateExponent modulus = message)
    (roundtrip : powMod (powMod multiplier exponent modulus) privateExponent modulus = multiplier) :
    powMod (blind ciphertext multiplier exponent modulus) privateExponent modulus =
      message * multiplier % modulus := by
  unfold blind
  rw [reduced_base, product_power, original, roundtrip]

theorem inverse_unblinds (message multiplier inverse modulus : Nat)
    (unit : multiplier * inverse % modulus = 1) :
    (message * multiplier % modulus) * inverse % modulus = message % modulus := by
  calc
    _ = message * multiplier * inverse % modulus := by simp [Nat.mul_mod]
    _ = message * (multiplier * inverse) % modulus := by rw [Nat.mul_assoc]
    _ = message % modulus := by rw [Nat.mul_mod, unit]; simp

theorem recover (ciphertext multiplier exponent privateExponent modulus message : Nat)
    (inside : message < modulus) (large : 1 < modulus)
    (unit : Nat.Coprime multiplier modulus)
    (original : powMod ciphertext privateExponent modulus = message)
    (roundtrip : powMod (powMod multiplier exponent modulus) privateExponent modulus = multiplier) :
    powMod (blind ciphertext multiplier exponent modulus) privateExponent modulus *
      inverseNat multiplier modulus % modulus = message := by
  rw [blinded_decryption _ _ _ _ _ _ original roundtrip,
    inverse_unblinds _ _ _ _ (inverse_nat_correct _ _ large unit), Nat.mod_eq_of_lt inside]

def decryptOnce (decrypt : Nat → Nat) (seen : List Nat) (ciphertext : Nat) : Option Nat :=
  if ciphertext ∈ seen then none else some (decrypt ciphertext)

theorem replay_rejected (decrypt : Nat → Nat) (seen : List Nat) (ciphertext : Nat)
    (replayed : ciphertext ∈ seen) : decryptOnce decrypt seen ciphertext = none := by
  simp [decryptOnce, replayed]

theorem fresh_ciphertext_decrypted (decrypt : Nat → Nat) (seen : List Nat) (ciphertext : Nat)
    (fresh : ciphertext ∉ seen) : decryptOnce decrypt seen ciphertext = some (decrypt ciphertext) := by
  simp [decryptOnce, fresh]

theorem replay_filter_bypassed :
    blind 3 2 3 55 = 24 ∧ powMod 24 27 55 = 29 ∧ 29 * inverseNat 2 55 % 55 = 42 := by
  decide +kernel

def run : IO Unit := IO.println s!"RSA blinding: recovered {powMod (blind 3 2 3 55) 27 55 * inverseNat 2 55 % 55}"
end Cryptopals.RSABlinding
