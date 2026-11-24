import PaddingBlindedHybrid48
import Mathlib.Data.Nat.Squarefree

set_option autoImplicit false

namespace Cryptopals.PaddingNonunitPower48

theorem residue_gcd (message modulus exponent : Nat) :
    Nat.gcd (message ^ exponent % modulus) modulus =
      Nat.gcd (message ^ exponent) modulus := by
  calc
    Nat.gcd (message ^ exponent % modulus) modulus =
        Nat.gcd modulus (message ^ exponent) :=
          (Nat.gcd_rec modulus (message ^ exponent)).symm
    _ = Nat.gcd (message ^ exponent) modulus := Nat.gcd_comm _ _

/-- Positive exponentiation and modular reduction preserve precisely the
    unit/nonunit distinction. -/
theorem powered_residue_coprime_iff (message modulus exponent : Nat)
    (positiveExponent : 0 < exponent) :
    Nat.Coprime (message ^ exponent % modulus) modulus ↔
      Nat.Coprime message modulus := by
  change Nat.gcd (message ^ exponent % modulus) modulus = 1 ↔
    Nat.gcd message modulus = 1
  rw [residue_gcd]
  exact Nat.coprime_pow_left_iff positiveExponent message modulus

/-- For squarefree modulus and a strictly internal nonunit message, the gcd
    of its powered residue with the modulus is a proper nontrivial divisor.
    The statement is independent of any inversion or oracle model. -/
theorem nonunit_power_exposes_proper_divisor (message modulus exponent : Nat)
    (squarefree : Squarefree modulus) (positiveExponent : 0 < exponent)
    (positiveMessage : 0 < message) (below : message < modulus)
    (nonunit : ¬Nat.Coprime message modulus) :
    let divisor := Nat.gcd (message ^ exponent % modulus) modulus
    1 < divisor ∧ divisor < modulus ∧ divisor ∣ modulus := by
  have modulusPositive : 0 < modulus := by omega
  have notPowerDivisible : ¬modulus ∣ message ^ exponent := by
    intro divisible
    have dividesMessage := (Squarefree.dvd_pow_iff_dvd squarefree
      (by omega : exponent ≠ 0)).mp divisible
    have lower := Nat.le_of_dvd positiveMessage dividesMessage
    omega
  have gcdLess : Nat.gcd (message ^ exponent) modulus < modulus := by
    have upper := Nat.gcd_le_right (message ^ exponent) modulusPositive
    by_contra notLess
    have equal : Nat.gcd (message ^ exponent) modulus = modulus := by omega
    have divisible : modulus ∣ message ^ exponent := by
      rw [← equal]
      exact Nat.gcd_dvd_left _ _
    exact notPowerDivisible divisible
  have gcdPositive : 0 < Nat.gcd (message ^ exponent) modulus :=
    Nat.gcd_pos_of_pos_right _ modulusPositive
  have gcdNotOne : Nat.gcd (message ^ exponent) modulus ≠ 1 := by
    intro one
    have reducedUnit : Nat.Coprime (message ^ exponent % modulus) modulus := by
      change Nat.gcd (message ^ exponent % modulus) modulus = 1
      rw [residue_gcd]
      exact one
    exact nonunit ((powered_residue_coprime_iff message modulus exponent
      positiveExponent).mp reducedUnit)
  have divisorBound : 1 < Nat.gcd (message ^ exponent % modulus) modulus ∧
      Nat.gcd (message ^ exponent % modulus) modulus < modulus := by
    rw [residue_gcd]
    omega
  exact ⟨divisorBound.1, divisorBound.2, Nat.gcd_dvd_right _ _⟩

theorem two_prime_modulus_squarefree (p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q) :
    Squarefree (p * q) := by
  have coprime : p.Coprime q := (Nat.coprime_primes primeP primeQ).mpr distinct
  exact (Nat.squarefree_mul coprime).mpr ⟨primeP.squarefree, primeQ.squarefree⟩

/-- For two distinct prime factors, the revealed proper gcd is exactly one of
    those factors; the statement has no probabilistic premise. -/
theorem two_prime_nonunit_reveals_factor (message exponent p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (positiveMessage : 0 < message) (below : message < p * q)
    (nonunit : ¬Nat.Coprime message (p * q)) :
    let divisor := Nat.gcd (message ^ exponent % (p * q)) (p * q)
    divisor = p ∨ divisor = q := by
  let divisor := Nat.gcd (message ^ exponent % (p * q)) (p * q)
  have proper := nonunit_power_exposes_proper_divisor message (p * q) exponent
    (two_prime_modulus_squarefree p q primeP primeQ distinct)
    positiveExponent positiveMessage below nonunit
  change divisor = p ∨ divisor = q
  by_cases pDivides : p ∣ divisor
  · obtain ⟨factor, factorEq⟩ := pDivides
    have factorDividesQ : factor ∣ q := by
      have dividesN : divisor ∣ p * q := proper.2.2
      rw [factorEq] at dividesN
      exact (Nat.mul_dvd_mul_iff_left primeP.pos).mp dividesN
    rcases primeQ.eq_one_or_self_of_dvd factor factorDividesQ with one | equalsQ
    · left
      simp [factorEq, one]
    · have equalN : divisor = p * q := by simp [factorEq, equalsQ]
      omega
  · have coprime : divisor.Coprime p :=
      ((primeP.coprime_iff_not_dvd).mpr pDivides).symm
    have dividesQ : divisor ∣ q := coprime.dvd_of_dvd_mul_left proper.2.2
    rcases primeQ.eq_one_or_self_of_dvd divisor dividesQ with one | equalsQ
    · omega
    · exact Or.inr equalsQ

theorem padded_power_unit_or_factor (message exponent p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (positiveMessage : 0 < message) (below : message < p * q) :
    Nat.Coprime message (p * q) ∨
      (let divisor := Nat.gcd (message ^ exponent % (p * q)) (p * q)
       divisor = p ∨ divisor = q) := by
  by_cases unit : Nat.Coprime message (p * q)
  · exact Or.inl unit
  · exact Or.inr (two_prime_nonunit_reveals_factor message exponent p q
      primeP primeQ distinct positiveExponent positiveMessage below unit)

end Cryptopals.PaddingNonunitPower48
