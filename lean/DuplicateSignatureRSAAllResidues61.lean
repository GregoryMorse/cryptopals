import ConcreteDuplicateRSA61
import RSAProductPrime

set_option autoImplicit false

/-! A valid replacement RSA private exponent works for every residue,
including zero divisors. Fermat's nonzero-element law alone is not enough.
Use the already proved all-residue prime-field law and any common period. -/
namespace Cryptopals.DuplicateSignatureRSAAllResidues61

open ModularArithmetic ConcreteDuplicateRSA61Inputs

theorem common_period_mod_prime (p period message repetitions : Nat)
    (prime : p.Prime) (divides : p - 1 ∣ period) :
    powMod message (1 + repetitions * period) p = message % p := by
  have source := RSA.prime_period p message (repetitions * (period / (p - 1))) prime
  simpa only [Nat.mul_assoc, Nat.div_mul_cancel divides] using source

theorem common_period_mod_product (p q period message repetitions : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (coprime : p.Coprime q)
    (dividesP : p - 1 ∣ period) (dividesQ : q - 1 ∣ period) :
    powMod message (1 + repetitions * period) (p * q) = message % (p * q) := by
  have modP : message ^ (1 + repetitions * period) ≡ message [MOD p] := by
    change message ^ (1 + repetitions * period) % p = message % p
    simpa only [powMod_eq] using common_period_mod_prime p period message repetitions primeP dividesP
  have modQ : message ^ (1 + repetitions * period) ≡ message [MOD q] := by
    change message ^ (1 + repetitions * period) % q = message % q
    simpa only [powMod_eq] using common_period_mod_prime q period message repetitions primeQ dividesQ
  rw [powMod_eq]
  exact (Nat.modEq_and_modEq_iff_modEq_mul coprime).mp ⟨modP, modQ⟩

theorem inverse_modulus_exponent_relation (period exponent privateExponent : Nat)
    (large : 1 < period)
    (inverse : exponent * privateExponent % period = 1 % period) :
    ∃ repetitions, exponent * privateExponent = 1 + repetitions * period := by
  have remainder : exponent * privateExponent % period = 1 := by
    simpa only [Nat.mod_eq_of_lt large] using inverse
  refine ⟨(exponent * privateExponent) / period, ?_⟩
  calc
    exponent * privateExponent = exponent * privateExponent % period +
        period * (exponent * privateExponent / period) := (Nat.mod_add_div _ _).symm
    _ = 1 + (exponent * privateExponent / period) * period := by
      rw [remainder, Nat.mul_comm period]

theorem rsa_lcm_all_residues (p q exponent privateExponent message : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (coprime : p.Coprime q)
    (large : 1 < Nat.lcm (p - 1) (q - 1))
    (inverse : exponent * privateExponent % Nat.lcm (p - 1) (q - 1) =
      1 % Nat.lcm (p - 1) (q - 1))
    (inside : message < p * q) :
    powMod (powMod message exponent (p * q)) privateExponent (p * q) = message := by
  obtain ⟨repetitions, relation⟩ := inverse_modulus_exponent_relation _ _ _ large inverse
  rw [nested_power, relation]
  simpa only [Nat.mod_eq_of_lt inside] using common_period_mod_product
    p q (Nat.lcm (p - 1) (q - 1)) message repetitions primeP primeQ coprime
    (Nat.dvd_lcm_left _ _) (Nat.dvd_lcm_right _ _)

theorem replacement_private_key_all_residues (value : Nat) (inside : value < p * q) :
    powMod (powMod value exponent (p * q)) privateExponent (p * q) = value := by
  exact rsa_lcm_all_residues p q exponent privateExponent value
    p_prime q_prime p_q_coprime (by decide +kernel) private_inverse_mod_lcm inside

end Cryptopals.DuplicateSignatureRSAAllResidues61
