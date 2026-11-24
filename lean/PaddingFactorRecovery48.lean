import PaddingNonunitPower48
import RSAProductPrime

set_option autoImplicit false

namespace Cryptopals.PaddingFactorRecovery48
open Cryptopals.ModularArithmetic Cryptopals.RSA
open Cryptopals.PaddingNonunitPower48

def factorFromResidue (ciphertext modulus : Nat) : Nat :=
  Nat.gcd ciphertext modulus

def periodFromFactor (modulus factor : Nat) : Nat :=
  (factor - 1) * (modulus / factor - 1)

def recoverFromFactor (ciphertext exponent modulus : Nat) : Nat :=
  let factor := factorFromResidue ciphertext modulus
  powMod ciphertext (inverse exponent (periodFromFactor modulus factor)).toNat modulus

theorem left_factor_quotient (p q : Nat) (positiveP : 0 < p) :
    (p * q) / p = q := by
  exact Nat.mul_div_cancel_left q positiveP

theorem right_factor_quotient (p q : Nat) (positiveQ : 0 < q) :
    (p * q) / q = p := by
  rw [Nat.mul_comm p q]
  exact left_factor_quotient q p positiveQ

theorem computed_all_residue_roundtrip (p q exponent message : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inside : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    powMod (powMod message exponent (p * q))
      (inverse exponent ((p - 1) * (q - 1))).toNat (p * q) = message := by
  obtain ⟨repetitions, relation⟩ := computed_inverse_relation exponent
    ((p - 1) * (q - 1)) largePeriod coprimeExponent
  exact rsa_all_residues p q exponent
    (inverse exponent ((p - 1) * (q - 1))).toNat repetitions message
    primeP primeQ distinct inside relation

/-- The gcd-derived factor supplies the exact period used by the Euclidean
    inverse. The modular round trip is valid for every internal residue,
    including nonunits. -/
theorem nonunit_factor_recovers (message exponent p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (positiveMessage : 0 < message) (inside : message < p * q)
    (nonunit : ¬Nat.Coprime message (p * q))
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    recoverFromFactor (powMod message exponent (p * q)) exponent (p * q) = message := by
  have observed : factorFromResidue (powMod message exponent (p * q)) (p * q) = p ∨
      factorFromResidue (powMod message exponent (p * q)) (p * q) = q := by
    simpa only [factorFromResidue, powMod_eq] using
      two_prime_nonunit_reveals_factor message exponent p q
        primeP primeQ distinct positiveExponent positiveMessage inside nonunit
  have roundtrip := computed_all_residue_roundtrip p q exponent message
    primeP primeQ distinct inside largePeriod coprimeExponent
  rcases observed with factorP | factorQ
  · unfold recoverFromFactor periodFromFactor
    rw [factorP]
    dsimp only
    rw [left_factor_quotient p q primeP.pos]
    exact roundtrip
  · unfold recoverFromFactor periodFromFactor
    rw [factorQ]
    dsimp only
    rw [right_factor_quotient p q primeQ.pos]
    simpa only [Nat.mul_comm (q - 1) (p - 1)] using roundtrip

end Cryptopals.PaddingFactorRecovery48
