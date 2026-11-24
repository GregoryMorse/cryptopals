import PaddingSelectedAllResidues48
import PaddingSelectedUnblind48
import PaddingBranchGood48

set_option autoImplicit false
set_option maxRecDepth 8192

namespace Cryptopals.PaddingSelectedAllRecovery48
open Cryptopals.PaddingSelectedAllResidues48
open Cryptopals.PaddingSelectedUnblind48
open Cryptopals.PaddingSelectedFiber48
open Cryptopals.PaddingSampledResume129
open Cryptopals.ModularArithmetic
open Cryptopals.PaddingNonunitRecovery48
open Cryptopals.PaddingBranchGood48

/-- The observable powered-ciphertext branch returns either the selected
    source-based unblinding or the deterministic factor-based recovery. -/
noncomputable def allResidueReadout
    (message exponent blocks p q space fuel : Nat)
    (factorWords : FactorWords (p * q) (129 * 262144))
    (controllerWords : SourceWords129 (p * q) space) : Option Int := by
  classical
  exact branchReadout
    (Nat.Coprime (powMod message exponent (p * q)) (p * q))
    (fun pair => selectedUnblindedReadout message blocks (p * q) space fuel
      (129 * 262144) pair.1 pair.2)
    (some (recoverNonunit (powMod message exponent (p * q)) exponent (p * q) : Int))
    (factorWords, controllerWords)

noncomputable def allResidueRecoveryFailure
    (message exponent blocks p q space fuel : Nat) :
    Finset ((FactorWords (p * q) (129 * 262144)) ×
      SourceWords129 (p * q) space) := by
  classical
  exact branchBad (Nat.Coprime (powMod message exponent (p * q)) (p * q))
    (unitReadoutFailure message blocks (p * q) space fuel (129 * 262144))

theorem all_residue_recovery_failure_count_128
    (message exponent blocks p q space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent) (canonicalMessage : message < p * q)
    (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q)) :
    (allResidueRecoveryFailure message exponent blocks p q space fuel).card *
        2 ^ 128 ≤
      (p * q) ^ (129 * 262144) *
        space ^ (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q) *
          Cryptopals.PaddingSecurityBudget47.samplerAttemptsFor 130
            (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q))) := by
  classical
  change (branchBad (Nat.Coprime (powMod message exponent (p * q)) (p * q))
    (unitReadoutFailure message blocks (p * q) space fuel (129 * 262144))).card *
    2 ^ 128 ≤ _
  apply branch_bad_count_128
  intro observed
  have relation :
      Nat.Coprime (powMod message exponent (p * q)) (p * q) ↔
        Nat.Coprime message (p * q) := by
    simpa only [powMod_eq] using
      (Cryptopals.PaddingNonunitPower48.powered_residue_coprime_iff
        message (p * q) exponent positiveExponent)
  exact unit_recovery_failure_count_128 message blocks p q space fuel
    primeP primeQ distinct (relation.mp observed) canonicalMessage
    blocksPositive wide byteWidth within half

theorem good_all_residue_source_recovers
    (message exponent blocks p q space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent) (canonicalMessage : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (factorWords : FactorWords (p * q) (129 * 262144))
    (controllerWords : SourceWords129 (p * q) space)
    (good : (factorWords, controllerWords) ∉
      allResidueRecoveryFailure message exponent blocks p q space fuel) :
    allResidueReadout message exponent blocks p q space fuel
      factorWords controllerWords = some (message : Int) := by
  classical
  change branchReadout
    (Nat.Coprime (powMod message exponent (p * q)) (p * q))
    (fun pair : FactorWords (p * q) (129 * 262144) ×
      SourceWords129 (p * q) space =>
      selectedUnblindedReadout message blocks (p * q) space fuel (129 * 262144)
        pair.1 pair.2)
    (some (recoverNonunit (powMod message exponent (p * q)) exponent (p * q) : Int))
    (factorWords, controllerWords) = some (message : Int)
  apply good_branch_recovers
  · intro source sourceGood
    exact not_unit_failure_recovers message blocks (p * q) space fuel
      (129 * 262144) source.1 source.2 sourceGood
  · intro observed
    have recovered := observed_nonunit_recovers message exponent p q
      primeP primeQ distinct positiveExponent canonicalMessage observed
      largePeriod coprimeExponent
    simp only [recovered]
  · exact good

end Cryptopals.PaddingSelectedAllRecovery48
