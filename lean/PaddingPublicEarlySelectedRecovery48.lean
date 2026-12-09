import PaddingPublicEarlySelectedSource48
import PaddingSelectedUnblind48
import PaddingPublicEarlyAllResidues48

set_option autoImplicit false
set_option maxRecDepth 2048

namespace Cryptopals.PaddingPublicEarlySelectedRecovery48

open PaddingBlindingSelect48 PaddingUnitPermutation48 PaddingSelectedFiber48
open PaddingSelectedJoint48 PaddingSelectedCanonical48 PaddingJointSource48
open PaddingJointGood48 PaddingSelectedUnblind48
open PaddingPublicEarlyHybrid129 PaddingPublicEarlySelectedSource48
open PaddingPublicEarlyAllResidues48 PaddingSampledResume129 PaddingSecurityBudget47
open PaddingBlindedHybrid48 ModularArithmetic RSA

/-- Mathematical selected-factor route. The source selector is indexed by the
    original value; the concrete public-service selection correspondence is
    a separate obligation. The controller ciphertext itself uses only public
    ciphertext and the selected factor. -/
@[irreducible] noncomputable def selectedEarlyReadout
    (message exponent p q blocks space fuel draws : Nat)
    (factorWords : FactorWords (p * q) draws)
    (controllerWords : SourceWords129 (p * q) space) : Option Int := by
  classical
  match firstGoodIndex message (4 * blocks) (p * q) draws factorWords with
  | none => exact none
  | some index =>
      let factor := factorWords index
      let target := multiplyResidue message (p * q) factor
      exact unblindResult
        (earlyHybridReadout129 (idealOracle (4 * blocks) (p * q) target)
          p q exponent
          (publicMaskedCiphertext (powMod message exponent (p * q))
            factor.val exponent (p * q))
          ((4 * blocks : Nat) : Int) space fuel controllerWords)
        (inverse factor.val (p * q)) (p * q : Nat)

theorem good_pair_selected_early_recovers
    (message exponent p q blocks space fuel draws : Nat)
    (canonicalMessage : message < p * q)
    (largeModulus : 1 < p * q)
    (factorWords : FactorWords (p * q) draws)
    (controllerWords : SourceWords129 (p * q) space)
    (good : (factorWords, controllerWords) ∉ badPairs
      (badBlindingWords message (4 * blocks) (p * q) draws)
      (earlySelectedControllerBad message exponent p q blocks space fuel
        draws)) :
    selectedEarlyReadout message exponent p q blocks space fuel draws
      factorWords controllerWords = some (message : Int) := by
  classical
  have components := good_pair_components
    (badBlindingWords message (4 * blocks) (p * q) draws)
    (earlySelectedControllerBad message exponent p q blocks space fuel draws)
    factorWords controllerWords good
  obtain ⟨index, selected⟩ := first_good_index_exists_of_not_bad
    message (4 * blocks) (p * q) draws factorWords components.1
  let factor := factorWords index
  let target := multiplyResidue message (p * q) factor
  have accepted : UnitPrefix (4 * blocks) (p * q) target :=
    first_good_index_sound message (4 * blocks) (p * q) draws
      factorWords index selected
  have selectedGood : controllerWords ∉ earlyHybridFailure129 p q exponent
      ((4 * blocks : Nat) : Int) target
      (idealOracle (4 * blocks) (p * q) target) space fuel := by
    simpa only [earlySelectedControllerBad, selected] using components.2
  have readout : earlyHybridReadout129
      (idealOracle (4 * blocks) (p * q) target) p q exponent
      (powMod target.val exponent (p * q)) ((4 * blocks : Nat) : Int)
      space fuel controllerWords = some (target.val : Int) := by
    have noFailure : ¬(earlyHybridReadout129
        (idealOracle (4 * blocks) (p * q) target) p q exponent
        (powMod target.val exponent (p * q)) ((4 * blocks : Nat) : Int)
        space fuel controllerWords ≠ some (target.val : Int)) := by
      simpa only [earlyHybridFailure129, Finset.mem_filter,
        Finset.mem_univ, true_and] using selectedGood
    exact not_not.mp noFailure
  have maskedEq : publicMaskedCiphertext
      (powMod message exponent (p * q)) factor.val exponent (p * q) =
        powMod target.val exponent (p * q) := by
    exact public_masked_ciphertext_eq_power message factor.val exponent (p * q)
  have roundtrip := selected_unblind_roundtrip message (4 * blocks) (p * q)
    factor canonicalMessage largeModulus accepted
  simp only [selectedEarlyReadout, selected, unblindResult]
  change Option.map
    (fun candidate => (candidate * inverse factor.val (p * q)) %
      (p * q : Nat))
    (earlyHybridReadout129 (idealOracle (4 * blocks) (p * q) target)
      p q exponent
      (publicMaskedCiphertext (powMod message exponent (p * q))
        factor.val exponent (p * q))
      ((4 * blocks : Nat) : Int) space fuel controllerWords) =
      some (message : Int)
  rw [maskedEq, readout]
  simpa only [Option.map_some] using congrArg some roundtrip

/-- The counted bad event contains every wrong or missing result. Keeping the
    implication explicit avoids expanding the large source function inside
    a second Finset filter. -/
theorem selected_early_result_budget_128
    (message exponent inverseExponent p q blocks space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (unitMessage : Nat.Coprime message (p * q))
    (canonicalMessage : message < p * q)
    (positiveExponent : 0 < exponent)
    (positiveInverse : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q)) :
    (badPairs
      (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
      (earlySelectedControllerBad message exponent p q blocks space fuel
        (129 * 262144))).card * 2 ^ 128 ≤
      (p * q) ^ (129 * 262144) *
        space ^ (recoveryTrialsFor 130 (p * q) *
          samplerAttemptsFor 130 (recoveryTrialsFor 130 (p * q))) ∧
    ∀ (factorWords : FactorWords (p * q) (129 * 262144))
      (controllerWords : SourceWords129 (p * q) space),
      (factorWords, controllerWords) ∉ badPairs
        (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
        (earlySelectedControllerBad message exponent p q blocks space fuel
          (129 * 262144)) →
      selectedEarlyReadout message exponent p q blocks space fuel
        (129 * 262144) factorWords controllerWords = some (message : Int) := by
  have largeModulus : 1 < p * q :=
    one_lt_mul'' primeP.one_lt primeQ.one_lt
  exact ⟨early_selected_joint_bad_count_128 message exponent
    inverseExponent p q blocks space fuel primeP primeQ distinct
    unitMessage positiveExponent positiveInverse key blocksPositive wide
    byteWidth within half,
    fun factorWords controllerWords good =>
      good_pair_selected_early_recovers message exponent p q blocks space fuel
        (129 * 262144) canonicalMessage largeModulus factorWords
        controllerWords good⟩

end Cryptopals.PaddingPublicEarlySelectedRecovery48
