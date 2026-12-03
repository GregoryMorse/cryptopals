import PracticalLucasAdmission61
import DuplicateSignatureRSAAllResidues61

set_option autoImplicit false

/-! A constant-free, deterministic checker for supplied smooth-order RSA
parameters. It proves the two factors prime from their Lucas factor tables
and checks the exact signature equation and inverse period before returning
a replacement key. -/
namespace Cryptopals.CertifiedRsaInput61

open Cryptopals.PracticalLucasAdmission61
open Cryptopals.ModularArithmetic
open Cryptopals.DuplicateSignatureRSAAllResidues61

def Conditions (p q signature message exponent privateExponent : Nat)
    (pFactors qFactors : List Nat) : Prop :=
  2 ^ 127 <= p ∧ p < 2 ^ 128 ∧
  2 ^ 127 <= q ∧ q < 2 ^ 128 ∧
  p ≠ q ∧ Nat.gcd p q = 1 ∧
  1 < Nat.lcm (p - 1) (q - 1) ∧ message < p * q ∧
  validLucas p signature pFactors = true ∧
  validLucas q signature qFactors = true ∧
  0 < exponent ∧ 0 < privateExponent ∧ exponent ≠ 3 ∧
  exponent * privateExponent % Nat.lcm (p - 1) (q - 1) =
    1 % Nat.lcm (p - 1) (q - 1) ∧
  powMod signature exponent (p * q) = message

def check (p q signature message exponent privateExponent : Nat)
    (pFactors qFactors : List Nat) : Bool :=
  decide (2 ^ 127 <= p) && decide (p < 2 ^ 128) &&
  decide (2 ^ 127 <= q) && decide (q < 2 ^ 128) &&
  decide (p ≠ q) && decide (Nat.gcd p q = 1) &&
  decide (1 < Nat.lcm (p - 1) (q - 1)) &&
  decide (message < p * q) &&
  validLucas p signature pFactors && validLucas q signature qFactors &&
  decide (0 < exponent) && decide (0 < privateExponent) &&
  decide (exponent ≠ 3) &&
  decide (exponent * privateExponent % Nat.lcm (p - 1) (q - 1) =
    1 % Nat.lcm (p - 1) (q - 1)) &&
  decide (powMod signature exponent (p * q) = message)

theorem check_iff (p q signature message exponent privateExponent : Nat)
    (pFactors qFactors : List Nat) :
    check p q signature message exponent privateExponent pFactors qFactors = true
      <-> Conditions p q signature message exponent privateExponent
        pFactors qFactors := by
  simp [check, Conditions, Bool.and_eq_true]
  tauto

theorem checked_key_sound
    (p q signature message exponent privateExponent : Nat)
    (pFactors qFactors : List Nat)
    (accepted : check p q signature message exponent privateExponent
      pFactors qFactors = true) :
    p.Prime ∧ q.Prime ∧ p ≠ q ∧ Nat.gcd p q = 1 ∧
      exponent ≠ 3 ∧
      powMod signature exponent (p * q) = message ∧
      (forall value, value < p * q ->
        powMod (powMod value exponent (p * q)) privateExponent (p * q) = value) := by
  obtain ⟨_, _, _, _, distinct, coprime, periodLarge, _, left, right,
    _, _, different, inverse, verifies⟩ :=
    (check_iff p q signature message exponent privateExponent
      pFactors qFactors).mp accepted
  have coprimePQ : p.Coprime q := coprime
  have pPrime := valid_lucas_prime p signature pFactors left
  have qPrime := valid_lucas_prime q signature qFactors right
  have allResidues (value : Nat) (inside : value < p * q) :=
    rsa_lcm_all_residues p q exponent privateExponent value
      pPrime qPrime coprimePQ periodLarge inverse inside
  exact ⟨pPrime, qPrime, distinct, coprimePQ, different, verifies, allResidues⟩

end Cryptopals.CertifiedRsaInput61
