import RSAProductPrime

set_option autoImplicit false

namespace Cryptopals.PaddingMalleabilityMath48
open Cryptopals.ModularArithmetic
open Cryptopals.RSA

/-- Form an RSA query by multiplying a ciphertext by the encryption of a
    canonical multiplier. -/
def multipliedCiphertext (ciphertext multiplier exponent modulus : Nat) : Nat :=
  ciphertext * powMod multiplier exponent modulus % modulus

/-- Exact two-prime RSA algebra for every canonical message, including
    nonunits: decrypting the multiplied ciphertext returns the modular
    plaintext product. -/
theorem multiplied_ciphertext_decrypts
    (p q exponent inverseExponent repetitions message multiplier : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inverseRelation : exponent * inverseExponent =
      1 + repetitions * ((p - 1) * (q - 1))) :
    powMod
      (multipliedCiphertext (powMod message exponent (p * q)) multiplier
        exponent (p * q)) inverseExponent (p * q) =
      message * multiplier % (p * q) := by
  let modulus := p * q
  have positiveModulus : 0 < modulus := Nat.mul_pos primeP.pos primeQ.pos
  have queryEq :
      multipliedCiphertext (powMod message exponent modulus) multiplier
        exponent modulus = powMod (message * multiplier) exponent modulus := by
    simpa only [multipliedCiphertext] using
      (product_power message multiplier exponent modulus).symm
  rw [queryEq, ← reduced_base (message * multiplier) exponent modulus]
  exact rsa_all_residues p q exponent inverseExponent repetitions
    (message * multiplier % modulus) primeP primeQ distinct
    (Nat.mod_lt _ positiveModulus) inverseRelation

end Cryptopals.PaddingMalleabilityMath48
