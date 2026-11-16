import RSAParityExact
import RSAProductPrime

namespace Cryptopals.RSAParityExact
open Cryptopals.ModularArithmetic Cryptopals.RSA

/-- RSA round-trip for every integer, reduced modulo a product of distinct primes. -/
theorem rsa_roundtrip_reduced (p q exponent value : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (exponentCoprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    powMod (powMod value exponent (p * q))
      (inverse exponent ((p - 1) * (q - 1))).toNat (p * q) =
      value % (p * q) := by
  have positive : 0 < p * q := Nat.mul_pos hp.pos hq.pos
  have inside : value % (p * q) < p * q := Nat.mod_lt _ positive
  have result := computed_rsa_roundtrip p q exponent (value % (p * q))
    hp hq distinct inside exponentCoprime
  rw [reduced_base] at result
  exact result

/-- Every query in the parity attack decrypts to exactly the modeled residue. -/
theorem rsa_parity_oracle_at (p q exponent message count : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (exponentCoprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    powMod (ciphertextAt message exponent (p * q) count)
      (inverse exponent ((p - 1) * (q - 1))).toNat (p * q) =
      (2^count * message) % (p * q) := by
  simpa only [ciphertextAt] using
    rsa_roundtrip_reduced p q exponent (2^count * message)
      hp hq distinct exponentCoprime

end Cryptopals.RSAParityExact
