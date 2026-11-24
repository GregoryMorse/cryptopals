import PaddingEncryptedAllRecovery48
import PaddingExponentRelation48

set_option autoImplicit false

namespace Cryptopals.PaddingEncryptedFinal48
open Cryptopals.PaddingEncryptedAllRecovery48
open Cryptopals.PaddingSelectedAllRecovery48
open Cryptopals.PaddingSelectedFiber48
open Cryptopals.PaddingSampledResume129
open Cryptopals.PaddingExponentRelation48

/-- Complete mathematical RSA-query recovery certificate for every canonical
    residue. The exponent equation supplies positivity and coprimality, so
    these are not independent assumptions. The finite source law and work
    policy still require concrete realization outside this theorem. -/
theorem rsa_query_recovery_128
    (message exponent inverseExponent repetitions blocks p q space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inverseRelation : exponent * inverseExponent =
      1 + repetitions * ((p - 1) * (q - 1)))
    (canonicalMessage : message < p * q) (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q)) :
    (∀ (factorWords : FactorWords (p * q) (129 * 262144))
      (controllerWords : SourceWords129 (p * q) space),
      (factorWords, controllerWords) ∉
        allResidueRecoveryFailure message exponent blocks p q space fuel →
      encryptedAllReadout message exponent inverseExponent blocks p q space fuel
        factorWords controllerWords = some (message : Int)) ∧
    (allResidueRecoveryFailure message exponent blocks p q space fuel).card *
        2 ^ 128 ≤
      (p * q) ^ (129 * 262144) *
        space ^ (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q) *
          Cryptopals.PaddingSecurityBudget47.samplerAttemptsFor 130
            (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q))) := by
  have periodLarge := distinct_prime_period_large p q primeP primeQ distinct
  have exponentPositive := exponent_relation_positive exponent inverseExponent
    repetitions ((p - 1) * (q - 1)) inverseRelation
  have exponentCoprime := exponent_relation_gcd_one exponent inverseExponent
    repetitions ((p - 1) * (q - 1)) inverseRelation
  exact encrypted_all_recovery_certificate message exponent inverseExponent
    repetitions blocks p q space fuel primeP primeQ distinct inverseRelation
    exponentPositive canonicalMessage periodLarge exponentCoprime blocksPositive
    wide byteWidth within half

end Cryptopals.PaddingEncryptedFinal48
