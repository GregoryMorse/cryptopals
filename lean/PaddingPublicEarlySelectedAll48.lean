import PaddingPublicEarlySelectedRecovery48
import PaddingSelectedAllResidues48

set_option autoImplicit false
set_option maxRecDepth 2048

namespace Cryptopals.PaddingPublicEarlySelectedAll48

open PaddingBlindingSelect48 PaddingSelectedFiber48 PaddingJointSource48
open PaddingSelectedCanonical48 PaddingSelectedAllResidues48
open PaddingAllResidues48
open PaddingPublicEarlySelectedSource48 PaddingPublicEarlySelectedRecovery48
open PaddingNonunitRecovery48 PaddingSampledResume129 PaddingSecurityBudget47
open ModularArithmetic

/-- The observable powered-residue unit test selects the source-based route;
    the nonunit route returns the exact gcd-derived value. -/
noncomputable def earlySelectedAllReadout
    (message exponent p q blocks space fuel draws : Nat)
    (factorWords : FactorWords (p * q) draws)
    (controllerWords : SourceWords129 (p * q) space) : Option Int := by
  classical
  exact if Nat.Coprime (powMod message exponent (p * q)) (p * q) then
    selectedEarlyReadout message exponent p q blocks space fuel draws
      factorWords controllerWords
  else some (recoverNonunit (powMod message exponent (p * q))
    exponent (p * q) : Int)

/-- An exhausted factor source or a failed selected controller is the one
    counted product event. Nonunit inputs have an empty source event. -/
noncomputable def earlySelectedWholeSourceBad
    (message exponent p q blocks space fuel : Nat) :
    Finset ((FactorWords (p * q) (129 * 262144)) ×
      (SourceWords129 (p * q) space)) := by
  classical
  exact if Nat.Coprime (powMod message exponent (p * q)) (p * q) then
    badPairs
      (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
      (earlySelectedControllerBad message exponent p q blocks space fuel
        (129 * 262144))
  else ∅

theorem early_selected_whole_source_bad_count_128
    (message exponent inverseExponent p q blocks space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (positiveInverse : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q)) :
    (earlySelectedWholeSourceBad message exponent p q blocks space fuel).card *
      2 ^ 128 ≤
      (p * q) ^ (129 * 262144) *
        space ^ (recoveryTrialsFor 130 (p * q) *
          samplerAttemptsFor 130 (recoveryTrialsFor 130 (p * q))) := by
  classical
  change (if Nat.Coprime (powMod message exponent (p * q)) (p * q) then
    badPairs
      (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
      (earlySelectedControllerBad message exponent p q blocks space fuel
        (129 * 262144)) else ∅).card * 2 ^ 128 ≤ _
  apply branch_bad_count
  intro observed
  have unit : Nat.Coprime message (p * q) :=
    (observed_unit_iff message exponent (p * q) positiveExponent).mp observed
  exact early_selected_joint_bad_count_128 message exponent inverseExponent
    p q blocks space fuel primeP primeQ distinct unit positiveExponent
    positiveInverse key blocksPositive wide byteWidth within half

theorem good_early_selected_all_source_recovers
    (message exponent p q blocks space fuel : Nat)
    (factorWords : FactorWords (p * q) (129 * 262144))
    (controllerWords : SourceWords129 (p * q) space)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent) (inside : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (good : (factorWords, controllerWords) ∉
      earlySelectedWholeSourceBad message exponent p q blocks space fuel) :
    earlySelectedAllReadout message exponent p q blocks space fuel
      (129 * 262144) factorWords controllerWords = some (message : Int) := by
  classical
  by_cases observed : Nat.Coprime (powMod message exponent (p * q)) (p * q)
  · have goodPair : (factorWords, controllerWords) ∉ badPairs
        (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
        (earlySelectedControllerBad message exponent p q blocks space fuel
          (129 * 262144)) := by
      rw [earlySelectedWholeSourceBad, ite_eq_left observed] at good
      exact good
    have largeModulus : 1 < p * q :=
      one_lt_mul'' primeP.one_lt primeQ.one_lt
    have recovered := good_pair_selected_early_recovers message exponent p q
      blocks space fuel (129 * 262144) inside largeModulus factorWords
      controllerWords goodPair
    unfold earlySelectedAllReadout
    rw [ite_eq_left observed]
    exact recovered
  · have recovered := observed_nonunit_recovers message exponent p q
      primeP primeQ distinct positiveExponent inside observed largePeriod
      coprimeExponent
    simp [earlySelectedAllReadout, observed, recovered]

/-- Together these statements bound every wrong or missing result on the
    complete product source, including factor exhaustion and fallback
    rejection. The selector remains an abstract source-indexed model. -/
theorem early_selected_all_result_budget_128
    (message exponent inverseExponent p q blocks space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (positiveInverse : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (inside : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q)) :
    (earlySelectedWholeSourceBad message exponent p q blocks space fuel).card *
      2 ^ 128 ≤
      (p * q) ^ (129 * 262144) *
        space ^ (recoveryTrialsFor 130 (p * q) *
          samplerAttemptsFor 130 (recoveryTrialsFor 130 (p * q))) ∧
    ∀ (factorWords : FactorWords (p * q) (129 * 262144))
      (controllerWords : SourceWords129 (p * q) space),
      (factorWords, controllerWords) ∉
        earlySelectedWholeSourceBad message exponent p q blocks space fuel →
      earlySelectedAllReadout message exponent p q blocks space fuel
        (129 * 262144) factorWords controllerWords = some (message : Int) := by
  exact ⟨early_selected_whole_source_bad_count_128 message exponent
    inverseExponent p q blocks space fuel primeP primeQ distinct
    positiveExponent positiveInverse key blocksPositive wide byteWidth within half,
    fun factorWords controllerWords good =>
      good_early_selected_all_source_recovers message exponent p q blocks
        space fuel factorWords controllerWords primeP primeQ distinct
        positiveExponent inside largePeriod coprimeExponent good⟩

end Cryptopals.PaddingPublicEarlySelectedAll48
