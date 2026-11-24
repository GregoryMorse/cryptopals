import PaddingEncryptedSelected48
import PaddingSelectedAllRecovery48

set_option autoImplicit false

namespace Cryptopals.PaddingEncryptedAllRecovery48
open Cryptopals.PaddingEncryptedSelected48
open Cryptopals.PaddingSelectedAllRecovery48
open Cryptopals.PaddingSelectedUnblind48
open Cryptopals.PaddingSelectedFiber48
open Cryptopals.PaddingSampledResume129
open Cryptopals.PaddingBranchGood48
open Cryptopals.PaddingNonunitRecovery48
open Cryptopals.ModularArithmetic

noncomputable def encryptedAllReadout
    (message exponent inverseExponent blocks p q space fuel : Nat)
    (factorWords : FactorWords (p * q) (129 * 262144))
    (controllerWords : SourceWords129 (p * q) space) : Option Int := by
  classical
  exact branchReadout
    (Nat.Coprime (powMod message exponent (p * q)) (p * q))
    (fun pair => encryptedSelectedReadout message blocks p q exponent
      inverseExponent space fuel (129 * 262144) pair.1 pair.2)
    (some (recoverNonunit (powMod message exponent (p * q)) exponent (p * q) : Int))
    (factorWords, controllerWords)

theorem encrypted_all_readout_eq_ideal
    (message exponent inverseExponent repetitions blocks p q space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inverseRelation : exponent * inverseExponent =
      1 + repetitions * ((p - 1) * (q - 1)))
    (factorWords : FactorWords (p * q) (129 * 262144))
    (controllerWords : SourceWords129 (p * q) space) :
    encryptedAllReadout message exponent inverseExponent blocks p q space fuel
      factorWords controllerWords =
    allResidueReadout message exponent blocks p q space fuel
      factorWords controllerWords := by
  have unitEq :
      (fun pair : FactorWords (p * q) (129 * 262144) ×
        SourceWords129 (p * q) space =>
        encryptedSelectedReadout message blocks p q exponent inverseExponent
          space fuel (129 * 262144) pair.1 pair.2) =
      (fun pair => selectedUnblindedReadout message blocks (p * q) space fuel
        (129 * 262144) pair.1 pair.2) := by
    funext pair
    exact encrypted_selected_readout_eq_ideal message blocks p q exponent
      inverseExponent repetitions space fuel (129 * 262144)
      primeP primeQ distinct inverseRelation pair.1 pair.2
  unfold encryptedAllReadout allResidueReadout
  rw [unitEq]

/-- The counted all-residue bad set is a superset of every encrypted-query
    readout failure. Its finite count therefore certifies the recovery bound
    without expanding the very large raw-source Finset. -/
theorem encrypted_all_recovery_certificate
    (message exponent inverseExponent repetitions blocks p q space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inverseRelation : exponent * inverseExponent =
      1 + repetitions * ((p - 1) * (q - 1)))
    (positiveExponent : 0 < exponent) (canonicalMessage : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (blocksPositive : 0 < blocks)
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
  constructor
  · intro factorWords controllerWords good
    rw [encrypted_all_readout_eq_ideal message exponent inverseExponent
      repetitions blocks p q space fuel primeP primeQ distinct inverseRelation
      factorWords controllerWords]
    exact good_all_residue_source_recovers message exponent blocks p q space fuel
      primeP primeQ distinct positiveExponent canonicalMessage largePeriod
      coprimeExponent factorWords controllerWords good
  · exact all_residue_recovery_failure_count_128 message exponent blocks p q
      space fuel primeP primeQ distinct positiveExponent canonicalMessage
      blocksPositive wide byteWidth within half

end Cryptopals.PaddingEncryptedAllRecovery48
