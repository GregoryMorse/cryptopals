import PaddingPublicEarlyHybrid47
import PaddingAllResidues48

set_option autoImplicit false

namespace Cryptopals.PaddingPublicEarlyAllResidues48

open ModularArithmetic RSA PaddingBlindedHybrid48 PaddingNonunitRecovery48
open PaddingAllResidues48 PaddingPublicEarlyHybrid47
open PaddingSampledResume47 PaddingSampler128 PaddingUniformBudget UniformBelowLayout

/-- Construct the blinded ciphertext entirely from public values. -/
def publicMaskedCiphertext (ciphertext factor exponent modulus : Nat) : Nat :=
  ciphertext * powMod factor exponent modulus % modulus

theorem public_masked_ciphertext_eq_power
    (message factor exponent modulus : Nat) :
    publicMaskedCiphertext (powMod message exponent modulus) factor
      exponent modulus = powMod ((message * factor) % modulus)
        exponent modulus := by
  rw [reduced_base, product_power]
  rfl

theorem blinded_value_to_nat (message factor modulus : Nat) :
    (blindedValue (message : Int) (factor : Int) (modulus : Int)).toNat =
      (message * factor) % modulus := by
  unfold blindedValue
  rw [← Int.natCast_mul, ← Int.natCast_mod]
  rfl

/-- The unit branch uses the early controller and then public modular
    unblinding. The nonunit branch uses the exact gcd-based arithmetic. -/
def earlyAllResidueReadout (ciphertext exponent p q factor : Nat)
    (inverseFactor b : Int) (space fuel : Nat) (oracle : Int → Bool)
    (words : SourceWords (p * q) space) : Option Int :=
  if Nat.Coprime ciphertext (p * q) then
    unblindResult
      (earlyHybridReadout oracle p q exponent
        (publicMaskedCiphertext ciphertext factor exponent (p * q))
        b space fuel words) inverseFactor (p * q : Nat)
  else some (recoverNonunit ciphertext exponent (p * q) : Int)

theorem good_stream_early_all_residue_recovers
    (message exponent inverseExponent p q factor : Nat)
    (inverseFactor b : Int) (space fuel : Nat)
    (oracle : Int → Bool) (words : SourceWords (p * q) space)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (positiveInverse : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (inside : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (positiveB : 0 < b) (width : 3 * b ≤ (p * q : Nat))
    (factorInverse : Nat.Coprime message (p * q) →
      ((factor : Int) * inverseFactor) % (p * q : Nat) = 1)
    (blindedPrefix : Nat.Coprime message (p * q) →
      2 * b ≤ blindedValue (message : Int) factor (p * q : Nat) ∧
      blindedValue (message : Int) factor (p * q : Nat) < 3 * b)
    (honest : Nat.Coprime message (p * q) → ∀ multiplier,
      oracle multiplier = true ↔
        PaddingIntervals.PrefixAccepted
          (blindedValue (message : Int) factor (p * q : Nat) * multiplier)
          (p * q : Nat) b)
    (good : Nat.Coprime message (p * q) →
      words ∉ badStreams
        (blindedValue (message : Int) factor (p * q : Nat)) b (p * q) space) :
    earlyAllResidueReadout (powMod message exponent (p * q)) exponent
      p q factor inverseFactor b space fuel oracle words = some (message : Int) := by
  classical
  by_cases unit : Nat.Coprime message (p * q)
  · have positiveModulus : 0 < p * q := Nat.mul_pos primeP.pos primeQ.pos
    let target : Fin (p * q) :=
      ⟨(message * factor) % (p * q), Nat.mod_lt _ positiveModulus⟩
    have targetEq : (target.val : Int) =
        blindedValue (message : Int) factor (p * q : Nat) := by
      have nonnegative : 0 ≤
          blindedValue (message : Int) factor (p * q : Nat) := by
        have bounded := blindedPrefix unit
        omega
      change (((message * factor) % (p * q) : Nat) : Int) = _
      rw [← blinded_value_to_nat]
      exact Int.toNat_of_nonneg nonnegative
    have targetPrefix : 2 * b ≤ (target.val : Int) ∧
        (target.val : Int) < 3 * b := by
      simpa only [targetEq] using blindedPrefix unit
    have targetHonest : ∀ multiplier, oracle multiplier = true ↔
        PaddingIntervals.PrefixAccepted
          ((target.val : Int) * multiplier) (p * q : Nat) b := by
      simpa only [targetEq] using honest unit
    have targetGood : words ∉ badStreams (target.val : Int) b (p * q) space := by
      simpa only [targetEq] using good unit
    have maskedEq : publicMaskedCiphertext
        (powMod message exponent (p * q)) factor exponent (p * q) =
          powMod target.val exponent (p * q) := by
      exact public_masked_ciphertext_eq_power message factor exponent (p * q)
    have recovered := good_stream_early_hybrid_recovers p q exponent
      inverseExponent b space fuel target primeP primeQ distinct
      positiveExponent positiveInverse key positiveB width targetPrefix
      oracle targetHonest words targetGood
    have unblinded := unblind_roundtrip (message : Int) factor inverseFactor
      (p * q : Nat) (by exact ⟨by omega, by exact_mod_cast inside⟩)
      (factorInverse unit)
    have observedUnit :=
      (observed_unit_iff message exponent (p * q) positiveExponent).mpr unit
    unfold earlyAllResidueReadout
    rw [ite_eq_left observedUnit]
    simp only [maskedEq, recovered, unblindResult, Option.map_some]
    simpa only [Nat.cast_mul, targetEq] using congrArg some unblinded
  · have observedNonunit : ¬Nat.Coprime
        (powMod message exponent (p * q)) (p * q) := by
      intro observed
      exact unit ((observed_unit_iff message exponent (p * q)
        positiveExponent).mp observed)
    have recovered := nonunit_recovers_including_zero message exponent p q
      primeP primeQ distinct positiveExponent inside unit largePeriod
      coprimeExponent
    simp [earlyAllResidueReadout, observedNonunit, recovered]

noncomputable def earlyAllResidueFailure
    (message exponent p q factor : Nat) (inverseFactor b : Int)
    (space fuel : Nat) (oracle : Int → Bool) :
    Finset (SourceWords (p * q) space) := by
  classical
  exact Finset.univ.filter (fun words =>
    earlyAllResidueReadout (powMod message exponent (p * q)) exponent
      p q factor inverseFactor b space fuel oracle words ≠ some (message : Int))

/-- Whole-result finite-source bound, including wrong output, no output,
    sampler rejection and exhaustion. The nonunit branch has empty failure. -/
theorem early_all_residue_failure_count_128
    (message exponent inverseExponent p q factor : Nat)
    (inverseFactor b : Int) (space fuel : Nat) (oracle : Int → Bool)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (positiveInverse : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (inside : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (p * q : Nat))
    (byteWidth : (p * q : Int) < 65536 * b)
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q))
    (factorInverse : Nat.Coprime message (p * q) →
      ((factor : Int) * inverseFactor) % (p * q : Nat) = 1)
    (blindedPrefix : Nat.Coprime message (p * q) →
      2 * b ≤ blindedValue (message : Int) factor (p * q : Nat) ∧
      blindedValue (message : Int) factor (p * q : Nat) < 3 * b)
    (honest : Nat.Coprime message (p * q) → ∀ multiplier,
      oracle multiplier = true ↔
        PaddingIntervals.PrefixAccepted
          (blindedValue (message : Int) factor (p * q : Nat) * multiplier)
          (p * q : Nat) b) :
    (earlyAllResidueFailure message exponent p q factor inverseFactor b
      space fuel oracle).card * 2 ^ 128 ≤
      space ^ (recoveryTrials (p * q) *
        samplerAttempts (recoveryTrials (p * q))) := by
  classical
  by_cases unit : Nat.Coprime message (p * q)
  · have messageInverse := canonical_unit_inverse message p q primeP primeQ unit
    have targetInverse := blinded_unit (message : Int) factor
      (inverse message (p * q)) inverseFactor (p * q : Nat)
      messageInverse (factorInverse unit)
    have subset : earlyAllResidueFailure message exponent p q factor
        inverseFactor b space fuel oracle ⊆
          badStreams (blindedValue (message : Int) factor (p * q : Nat))
            b (p * q) space := by
      intro words member
      by_contra good
      exact (Finset.mem_filter.mp member).2
        (good_stream_early_all_residue_recovers message exponent
          inverseExponent p q factor inverseFactor b space fuel oracle words
          primeP primeQ distinct positiveExponent positiveInverse key inside
          largePeriod coprimeExponent (by omega) (by omega)
          factorInverse blindedPrefix honest (fun _ => good))
    have sourceCount := source_bad_count_128
      (blindedValue (message : Int) factor (p * q : Nat))
      (inverseFactor * inverse message (p * q)) b (p * q) space
      largeB even wide byteWidth
      (by have bounds := blindedPrefix unit; omega)
      targetInverse within half
    exact Nat.le_trans
      (Nat.mul_le_mul_right (2 ^ 128) (Finset.card_le_card subset))
      sourceCount
  · have observedNonunit : ¬Nat.Coprime
        (powMod message exponent (p * q)) (p * q) := by
      intro observed
      exact unit ((observed_unit_iff message exponent (p * q)
        positiveExponent).mp observed)
    have recovered := nonunit_recovers_including_zero message exponent p q
      primeP primeQ distinct positiveExponent inside unit largePeriod
      coprimeExponent
    have empty : earlyAllResidueFailure message exponent p q factor
        inverseFactor b space fuel oracle = ∅ := by
      simp [earlyAllResidueFailure, earlyAllResidueReadout,
        observedNonunit, recovered]
    simp [empty]

end Cryptopals.PaddingPublicEarlyAllResidues48
