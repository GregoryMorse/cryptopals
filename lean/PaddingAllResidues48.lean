import PaddingBlindedHybrid48
import PaddingNonunitRecovery48

set_option autoImplicit false

namespace Cryptopals.PaddingAllResidues48
open Cryptopals.ModularArithmetic
open Cryptopals.RSA
open Cryptopals.PaddingBlindedHybrid48
open Cryptopals.PaddingNonunitRecovery48
open Cryptopals.PaddingNonunitPower48
open PaddingIntervals PaddingAdaptiveResumeJoin47 PaddingSampledResume47
open PaddingSampler128 PaddingUniformBudget

theorem observed_unit_iff (message exponent modulus : Nat)
    (positiveExponent : 0 < exponent) :
    Nat.Coprime (powMod message exponent modulus) modulus ↔
      Nat.Coprime message modulus := by
  simpa only [powMod_eq] using
    powered_residue_coprime_iff message modulus exponent positiveExponent

theorem canonical_unit_inverse (message p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime)
    (unit : Nat.Coprime message (p * q)) :
    ((message : Int) * inverse message (p * q)) % ((p * q : Nat) : Int) = 1 := by
  have pLarge : 1 < p := primeP.one_lt
  have qLarge : 1 < q := primeQ.one_lt
  have modulusLarge : 1 < p * q := by nlinarith
  exact inverse_correct message (p * q) modulusLarge unit

/-- A common source space for the unit hybrid and the deterministic nonunit
    recovery branch. The latter does not consume source words. -/
noncomputable def allResidueFailure (message exponent p q space fuel : Nat)
    (inverseFactor b : Int) (oracle : Int → Bool) :
    Finset (SourceWords (p * q) space) := by
  classical
  exact if Nat.Coprime (powMod message exponent (p * q)) (p * q) then
    unblindedFailure (message : Int) inverseFactor b oracle (p * q) space fuel
  else
    Finset.univ.filter (fun _ =>
      recoverNonunit (powMod message exponent (p * q)) exponent (p * q) ≠ message)

theorem nonunit_failure_empty (message exponent p q space fuel : Nat)
    (inverseFactor b : Int) (oracle : Int → Bool)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent) (inside : message < p * q)
    (nonunit : ¬Nat.Coprime message (p * q))
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    allResidueFailure message exponent p q space fuel inverseFactor b oracle = ∅ := by
  have recovered := nonunit_recovers_including_zero message exponent p q
    primeP primeQ distinct positiveExponent inside nonunit largePeriod coprimeExponent
  have observedNonunit : ¬Nat.Coprime (powMod message exponent (p * q)) (p * q) :=
    fun observed => nonunit ((observed_unit_iff message exponent (p * q)
      positiveExponent).mp observed)
  simp [allResidueFailure, observedNonunit, recovered]

/-- The same finite source law bounds failure for every canonical residue.
    Unit-route premises are conditional on the input actually being a unit. -/
theorem all_residue_failure_count_128
    (message exponent p q space fuel : Nat)
    (factor inverseFactor b : Int) (oracle : Int → Bool)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent) (inside : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ ((p * q : Nat) : Int))
    (byteWidth : ((p * q : Nat) : Int) < 65536 * b)
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q))
    (factorInverse : Nat.Coprime message (p * q) →
      (factor * inverseFactor) % ((p * q : Nat) : Int) = 1)
    (blindedPrefix : Nat.Coprime message (p * q) →
      2 * b ≤ blindedValue (message : Int) factor ((p * q : Nat) : Int) ∧
      blindedValue (message : Int) factor ((p * q : Nat) : Int) < 3 * b)
    (honest : Nat.Coprime message (p * q) → ∀ multiplier,
      oracle multiplier = true ↔
        PrefixAccepted
          (blindedValue (message : Int) factor ((p * q : Nat) : Int) * multiplier)
          ((p * q : Nat) : Int) b) :
    (allResidueFailure message exponent p q space fuel inverseFactor b oracle).card *
        2 ^ 128 ≤
      space ^ (recoveryTrials (p * q) * samplerAttempts (recoveryTrials (p * q))) := by
  by_cases unit : Nat.Coprime message (p * q)
  · have observedUnit : Nat.Coprime (powMod message exponent (p * q)) (p * q) :=
      (observed_unit_iff message exponent (p * q) positiveExponent).mpr unit
    have canonical : 0 ≤ (message : Int) ∧
        (message : Int) < ((p * q : Nat) : Int) := by omega
    have counted := unblinded_failure_count_128
      (message : Int) factor (inverse message (p * q)) inverseFactor b
      (p * q) space fuel largeB even wide byteWidth canonical
      (canonical_unit_inverse message p q primeP primeQ unit)
      (factorInverse unit) (blindedPrefix unit)
      within half oracle (honest unit)
    simpa only [allResidueFailure, ite_eq_left observedUnit] using counted
  · have empty := nonunit_failure_empty message exponent p q space fuel
      inverseFactor b oracle primeP primeQ distinct positiveExponent inside
      unit largePeriod coprimeExponent
    simp [empty]

/-- For a canonical unit blinding factor, both inverses used by the unit
    route are computed by the checked Euclidean algorithm. -/
theorem computed_factor_failure_count_128
    (message exponent p q space fuel factor : Nat)
    (b : Int) (oracle : Int → Bool)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent) (inside : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (factorUnit : Nat.Coprime factor (p * q))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ ((p * q : Nat) : Int))
    (byteWidth : ((p * q : Nat) : Int) < 65536 * b)
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q))
    (blindedPrefix : Nat.Coprime message (p * q) →
      2 * b ≤ blindedValue (message : Int) (factor : Int) ((p * q : Nat) : Int) ∧
      blindedValue (message : Int) (factor : Int) ((p * q : Nat) : Int) < 3 * b)
    (honest : Nat.Coprime message (p * q) → ∀ multiplier,
      oracle multiplier = true ↔
        PrefixAccepted
          (blindedValue (message : Int) (factor : Int) ((p * q : Nat) : Int) * multiplier)
          ((p * q : Nat) : Int) b) :
    (allResidueFailure message exponent p q space fuel
        (inverse factor (p * q)) b oracle).card * 2 ^ 128 ≤
      space ^ (recoveryTrials (p * q) * samplerAttempts (recoveryTrials (p * q))) := by
  exact all_residue_failure_count_128 message exponent p q space fuel
    (factor : Int) (inverse factor (p * q)) b oracle primeP primeQ distinct
    positiveExponent inside largePeriod coprimeExponent largeB even wide
    byteWidth within half
    (fun _ => canonical_unit_inverse factor p q primeP primeQ factorUnit)
    blindedPrefix honest

end Cryptopals.PaddingAllResidues48
