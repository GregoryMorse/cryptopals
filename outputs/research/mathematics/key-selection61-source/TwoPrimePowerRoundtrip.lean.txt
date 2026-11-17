import ModularArithmetic
import Mathlib.FieldTheory.Finite.Basic
import Mathlib.Data.Nat.ModEq

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwoPrimePowerRoundtrip

open ModularArithmetic

def FixesResidues (modulus exponent : Nat) : Prop :=
  ∀ value < modulus, powMod value exponent modulus = value

/-- The all-residue condition includes zero, which forces positive
exponent even when the unit group has order one. -/
theorem exponent_positive (modulus exponent : Nat) (nontrivial : 1 < modulus)
    (fixed : FixesResidues modulus exponent) : 0 < exponent := by
  by_contra nonpositive
  have zero : exponent = 0 := by omega
  have atZero := fixed 0 (by omega)
  rw [zero, powMod_eq, pow_zero, Nat.mod_eq_of_lt nontrivial] at atZero
  omega

/-- Test the all-residue property in a prime quotient of the input ring.
Each unit can be represented by a natural below the original modulus. -/
theorem congruence_of_prime_divisor (modulus exponent prime : Nat) (hp : prime.Prime)
    (divides : prime ∣ modulus) (within : prime ≤ modulus) (positive : 0 < exponent)
    (fixed : FixesResidues modulus exponent) : exponent ≡ 1 [MOD (prime - 1)] := by
  let : Fact prime.Prime := ⟨hp⟩
  have unitPower : ∀ x : (ZMod prime)ˣ, x ^ (exponent - 1) = 1 := by
    intro x
    let value := (x : ZMod prime).val
    have bounded : value < modulus := (ZMod.val_lt (x : ZMod prime)).trans_le within
    have modN : value ^ exponent ≡ value [MOD modulus] := by
      rw [Nat.ModEq, ← powMod_eq, fixed value bounded, Nat.mod_eq_of_lt bounded]
    have fieldPower : (x : ZMod prime) ^ exponent = (x : ZMod prime) := by
      have cast := (ZMod.natCast_eq_natCast_iff (value ^ exponent) value prime).mpr
        (modN.of_dvd divides)
      simpa only [Nat.cast_pow, value, ZMod.natCast_zmod_val] using cast
    have unitEq : x ^ exponent = x := by
      apply Units.ext
      simpa only [Units.val_pow_eq_pow_val] using fieldPower
    exact mul_right_cancel (b := x) (by
      rw [← pow_succ, show exponent - 1 + 1 = exponent by omega, unitEq, one_mul])
  have period : prime - 1 ∣ exponent - 1 := by
    simpa only [ZMod.card] using
      (FiniteField.forall_pow_eq_one_iff (K := ZMod prime) (exponent - 1)).mp unitPower
  obtain ⟨repetitions, relation⟩ := period
  have exponentEq : exponent = 1 + (prime - 1) * repetitions := by omega
  rw [exponentEq, Nat.ModEq, Nat.add_mul_mod_self_left]

theorem fixes_prime_of_congruence (prime exponent value : Nat) (hp : prime.Prime)
    (positive : 0 < exponent) (congruent : exponent ≡ 1 [MOD (prime - 1)]) :
    value ^ exponent ≡ value [MOD prime] := by
  let : Fact prime.Prime := ⟨hp⟩
  apply (ZMod.natCast_eq_natCast_iff (value ^ exponent) value prime).mp
  rw [Nat.cast_pow]
  by_cases zero : (value : ZMod prime) = 0
  · rw [zero, zero_pow (by omega)]
  · have period := ZMod.pow_card_sub_one_eq_one zero
    calc
      (value : ZMod prime)^exponent =
          (value : ZMod prime)^(exponent % (prime - 1)) := pow_eq_pow_mod _ period
      _ = (value : ZMod prime)^(1 % (prime - 1)) := congrArg (fun k : Nat => (value : ZMod prime)^k) congruent
      _ = (value : ZMod prime) := by rw [← pow_eq_pow_mod 1 period, pow_one]

/-- The Carmichael congruence characterizes every positive power that
acts as the identity on a product of distinct prime fields. -/
theorem fixes_iff (p q exponent : Nat) (hp : p.Prime) (hq : q.Prime) (different : p ≠ q) :
    FixesResidues (p*q) exponent ↔ 0 < exponent ∧ exponent ≡ 1 [MOD (p-1).lcm (q-1)] := by
  have pBound : p ≤ p*q := Nat.le_mul_of_pos_right p hq.pos
  have qBound : q ≤ p*q := Nat.le_mul_of_pos_left q hp.pos
  constructor
  · intro fixed
    have positive := exponent_positive _ _ (hp.one_lt.trans_le pBound) fixed
    exact ⟨positive, Nat.mod_lcm
      (congruence_of_prime_divisor _ _ _ hp (Nat.dvd_mul_right p q) pBound positive fixed)
      (congruence_of_prime_divisor _ _ _ hq (Nat.dvd_mul_left q p) qBound positive fixed)⟩
  · rintro ⟨positive, congruent⟩ value bounded
    have coprime := hp.coprime_iff_not_dvd.mpr fun divides =>
      different ((Nat.prime_dvd_prime_iff_eq hp hq).mp divides)
    have both := (Nat.modEq_and_modEq_iff_modEq_mul coprime).mp
      ⟨fixes_prime_of_congruence p exponent value hp positive (congruent.of_dvd (Nat.dvd_lcm_left _ _)),
       fixes_prime_of_congruence q exponent value hq positive (congruent.of_dvd (Nat.dvd_lcm_right _ _))⟩
    simpa only [Nat.ModEq, ← powMod_eq, Nat.mod_eq_of_lt bounded] using both

/-- Exact RSA key consistency for distinct primes and positive exponents.
The quantified check includes all nonunits of the product ring. -/
theorem roundtrip_iff (p q publicExponent privateExponent : Nat)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (publicPositive : 0 < publicExponent) (privatePositive : 0 < privateExponent) :
    (∀ value < p*q, powMod (powMod value publicExponent (p*q)) privateExponent (p*q) = value) ↔
      publicExponent*privateExponent ≡ 1 [MOD (p-1).lcm (q-1)] := by
  simp only [nested_power]
  change FixesResidues (p*q) (publicExponent*privateExponent) ↔ _
  rw [fixes_iff p q _ hp hq different]
  simp only [Nat.mul_pos publicPositive privatePositive, true_and]

/-- A public exponent admits exactly one canonical inverse exponent if
and only if it is coprime to the common period. The characterization
includes exponent zero and places the inverse in the least-residue range. -/
theorem canonical_inverse_iff (p q publicExponent : Nat)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q) :
    let period := (p-1).lcm (q-1)
    (∃! privateExponent : Nat, privateExponent < period ∧
      ∀ value < p*q, powMod (powMod value publicExponent (p*q)) privateExponent (p*q) = value) ↔
      publicExponent.Coprime period := by
  let period := (p-1).lcm (q-1)
  change (∃! privateExponent : Nat, privateExponent < period ∧ _) ↔ publicExponent.Coprime period
  have pLarge := hp.two_le
  have qLarge := hq.two_le
  have periodPositive : 0 < period := Nat.lcm_pos (by omega) (by omega)
  have periodLarge : 1 < period := by
    by_cases two : p = 2
    · have qBound : q-1 ≤ period := Nat.le_of_dvd periodPositive (Nat.dvd_lcm_right _ _)
      omega
    · have pBound : p-1 ≤ period := Nat.le_of_dvd periodPositive (Nat.dvd_lcm_left _ _)
      omega
  have characterization (d : Nat) :
      (∀ value < p*q, powMod (powMod value publicExponent (p*q)) d (p*q) = value) ↔
        0 < publicExponent*d ∧ publicExponent*d ≡ 1 [MOD period] := by
    simp only [nested_power]
    exact fixes_iff p q (publicExponent*d) hp hq different
  constructor
  · rintro ⟨d, ⟨_, roundtrip⟩, _⟩
    exact Nat.coprime_of_mul_modEq_one d ((characterization d).mp roundtrip).2
  · intro coprime
    obtain ⟨d, bounded, residue⟩ := Nat.exists_mul_mod_eq_one_of_coprime coprime periodLarge
    have inverse : publicExponent*d ≡ 1 [MOD period] := by
      simpa only [Nat.ModEq, Nat.mod_eq_of_lt periodLarge] using residue
    have positive : 0 < publicExponent*d := by
      by_contra failure
      have zero : publicExponent*d = 0 := by omega
      rw [zero, Nat.zero_mod] at residue
      omega
    refine ⟨d, ⟨bounded, (characterization d).mpr ⟨positive, inverse⟩⟩, ?_⟩
    intro other result
    have otherInverse := ((characterization other).mp result.2).2
    have same := Nat.ModEq.cancel_left_of_coprime
      (by simpa only [Nat.gcd_comm] using coprime) (otherInverse.trans inverse.symm)
    simpa only [Nat.ModEq, Nat.mod_eq_of_lt result.1, Nat.mod_eq_of_lt bounded] using same

/-- A repeated prime is unsuitable for a nontrivial exponent roundtrip.
The residue p itself witnesses the failure for every exponent above one. -/
theorem repeated_prime_fails (p exponent : Nat) (hp : p.Prime) (nontrivial : 1 < exponent) :
    p < p*p ∧ powMod p exponent (p*p) ≠ p := by
  have bound : p < p*p := by
    simpa only [Nat.mul_one] using Nat.mul_lt_mul_of_pos_left hp.one_lt hp.pos
  have divides : p*p ∣ p^exponent := by
    rw [← pow_two]
    exact pow_dvd_pow p (by omega)
  rw [powMod_eq, Nat.mod_eq_zero_of_dvd divides]
  exact ⟨bound, Nat.ne_of_lt hp.pos⟩

end Cryptopals.TwoPrimePowerRoundtrip
