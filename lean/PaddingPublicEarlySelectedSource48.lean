import PaddingPublicEarlyHybrid129
import PaddingSelectedCanonical48

set_option autoImplicit false
set_option maxRecDepth 2048

namespace Cryptopals.PaddingPublicEarlySelectedSource48

open PaddingBlindingSelect48 PaddingUnitPermutation48 PaddingSelectedFiber48
open PaddingSelectedJoint48 PaddingSelectedCanonical48 PaddingJointSource48
open PaddingPublicEarlyHybrid129 PaddingSampledResume129 PaddingSecurityBudget47
open PaddingIntervals ModularArithmetic RSA

/-- The controller's bad set depends on the first successful factor draw.
    An exhausted factor source has no controller fiber and is counted by the
    separate factor event in the product source. -/
noncomputable def earlySelectedControllerBad
    (message exponent p q blocks space fuel draws : Nat)
    (factorWords : FactorWords (p * q) draws) :
    Finset (SourceWords129 (p * q) space) := by
  classical
  match firstGoodIndex message (4 * blocks) (p * q) draws factorWords with
  | none => exact ∅
  | some index =>
      let target := multiplyResidue message (p * q) (factorWords index)
      exact earlyHybridFailure129 p q exponent ((4 * blocks : Nat) : Int)
        target (idealOracle (4 * blocks) (p * q) target) space fuel

theorem early_selected_controller_bad_count_129
    (message exponent inverseExponent p q blocks space fuel draws : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (positiveInverse : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q))
    (factorWords : FactorWords (p * q) draws)
    (good : factorWords ∉
      badBlindingWords message (4 * blocks) (p * q) draws) :
    (earlySelectedControllerBad message exponent p q blocks space fuel draws
      factorWords).card * 2 ^ 129 ≤
      Fintype.card (SourceWords129 (p * q) space) := by
  classical
  obtain ⟨index, selected⟩ := first_good_index_exists_of_not_bad
    message (4 * blocks) (p * q) draws factorWords good
  let target := multiplyResidue message (p * q) (factorWords index)
  have accepted : UnitPrefix (4 * blocks) (p * q) target :=
    first_good_index_sound message (4 * blocks) (p * q) draws
      factorWords index selected
  have initial : 2 * ((4 * blocks : Nat) : Int) ≤ (target.val : Int) ∧
      (target.val : Int) < 3 * ((4 * blocks : Nat) : Int) := by
    constructor
    · exact_mod_cast accepted.1
    · exact_mod_cast accepted.2.1
  have modulusLarge : 1 < p * q :=
    one_lt_mul'' primeP.one_lt primeQ.one_lt
  have inverseLaw : ((target.val : Int) *
      inverse target.val (p * q)) % (p * q : Nat) = 1 :=
    inverse_correct target.val (p * q) modulusLarge accepted.2.2
  have honest (multiplier : Int) :
      idealOracle (4 * blocks) (p * q) target multiplier = true ↔
        PrefixAccepted ((target.val : Int) * multiplier)
          (p * q : Nat) ((4 * blocks : Nat) : Int) := by
    simp only [idealOracle, decide_eq_true_eq]
  have counted := early_hybrid_failure_count_129 p q exponent inverseExponent
    (inverse target.val (p * q)) ((4 * blocks : Nat) : Int) space fuel
    target primeP primeQ distinct positiveExponent positiveInverse key
    (by omega) (by omega) (by exact_mod_cast wide)
    (by exact_mod_cast byteWidth) initial inverseLaw within half
    (idealOracle (4 * blocks) (p * q) target) honest
  simpa only [earlySelectedControllerBad, selected, SourceWords129,
    Fintype.card_fun, Fintype.card_fin] using counted

theorem early_selected_joint_bad_count_128
    (message exponent inverseExponent p q blocks space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (unitMessage : Nat.Coprime message (p * q))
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
          samplerAttemptsFor 130 (recoveryTrialsFor 130 (p * q))) := by
  classical
  have firstBound :
      (badBlindingWords message (4 * blocks) (p * q)
        (129 * 262144)).card * 2 ^ 129 ≤
        Fintype.card (FactorWords (p * q) (129 * 262144)) := by
    simpa only [FactorWords, Fintype.card_fun, Fintype.card_fin] using
      selected_blinding_bad_count_129 message blocks p q primeP primeQ
        distinct unitMessage (by omega) byteWidth
  have secondBound (factorWords : FactorWords (p * q) (129 * 262144))
      (good : factorWords ∉ badBlindingWords message (4 * blocks)
        (p * q) (129 * 262144)) :
      (earlySelectedControllerBad message exponent p q blocks space fuel
        (129 * 262144) factorWords).card * 2 ^ 129 ≤
        Fintype.card (SourceWords129 (p * q) space) :=
    early_selected_controller_bad_count_129 message exponent inverseExponent
      p q blocks space fuel (129 * 262144) primeP primeQ distinct
      positiveExponent positiveInverse key blocksPositive wide byteWidth
      within half factorWords good
  have combined := bad_pairs_good_fibers_count_128
    (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
    (earlySelectedControllerBad message exponent p q blocks space fuel
      (129 * 262144)) firstBound secondBound
  simpa only [FactorWords, SourceWords129, Fintype.card_fun,
    Fintype.card_fin] using combined

end Cryptopals.PaddingPublicEarlySelectedSource48
