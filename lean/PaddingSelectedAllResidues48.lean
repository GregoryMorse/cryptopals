import PaddingSelectedCanonical48
import PaddingNonunitRecovery48

set_option autoImplicit false
set_option maxRecDepth 2048

namespace Cryptopals.PaddingSelectedAllResidues48
open Cryptopals.PaddingBlindingSelect48 Cryptopals.PaddingJointSource48
open Cryptopals.PaddingSelectedFiber48
open Cryptopals.PaddingSelectedCanonical48
open Cryptopals.ModularArithmetic
open Cryptopals.PaddingNonunitPower48
open Cryptopals.PaddingNonunitRecovery48

/-- An observable branch inherits the unit event's finite count; the other
    branch consumes no random source and has an empty bad event. -/
theorem branch_bad_count {α : Type*} [DecidableEq α]
    (decision : Prop) [Decidable decision] (badUnit : Finset α) (total : Nat)
    (bound : decision → badUnit.card * 2 ^ 128 ≤ total) :
    (if decision then badUnit else ∅).card * 2 ^ 128 ≤ total := by
  by_cases observed : decision
  · simpa only [observed, ite_true] using bound observed
  · simp only [observed, ite_false, Finset.card_empty, Nat.zero_mul]
    exact Nat.zero_le _

/-- The powered ciphertext's observable unit test selects the randomized
    unit route; the nonunit recovery route has an empty source-failure set. -/
noncomputable def wholeSourceBad (message exponent blocks p q space fuel : Nat) :
    Finset ((FactorWords (p * q) (129 * 262144)) ×
      Cryptopals.PaddingSampledResume129.SourceWords129 (p * q) space) := by
  classical
  exact if Nat.Coprime (powMod message exponent (p * q)) (p * q) then
    badPairs
      (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
      (selectedControllerBad message blocks (p * q) space fuel
        (129 * 262144) (idealOracle (4 * blocks) (p * q)))
  else ∅

theorem whole_source_bad_count_128 (message exponent blocks p q space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent) (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q)) :
    (wholeSourceBad message exponent blocks p q space fuel).card * 2 ^ 128 ≤
      (p * q) ^ (129 * 262144) *
        space ^ (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q) *
          Cryptopals.PaddingSecurityBudget47.samplerAttemptsFor 130
            (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q))) := by
  classical
  change (if Nat.Coprime (powMod message exponent (p * q)) (p * q) then
    badPairs
      (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
      (selectedControllerBad message blocks (p * q) space fuel
        (129 * 262144) (idealOracle (4 * blocks) (p * q))) else ∅).card *
    2 ^ 128 ≤ _
  apply branch_bad_count
  intro observed
  have relation :
      Nat.Coprime (powMod message exponent (p * q)) (p * q) ↔
        Nat.Coprime message (p * q) := by
    simpa only [powMod_eq] using
      (powered_residue_coprime_iff message (p * q) exponent positiveExponent)
  exact canonical_selected_bad_count_128 message blocks p q space fuel
    primeP primeQ distinct (relation.mp observed) blocksPositive wide byteWidth
    within half

theorem observed_nonunit_recovers (message exponent p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent) (inside : message < p * q)
    (observed : ¬Nat.Coprime (powMod message exponent (p * q)) (p * q))
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    recoverNonunit (powMod message exponent (p * q)) exponent (p * q) = message := by
  have nonunit : ¬Nat.Coprime message (p * q) := by
    intro unit
    apply observed
    simpa only [powMod_eq] using
      (powered_residue_coprime_iff message (p * q) exponent positiveExponent).mpr unit
  exact nonunit_recovers_including_zero message exponent p q
    primeP primeQ distinct positiveExponent inside nonunit
    largePeriod coprimeExponent

end Cryptopals.PaddingSelectedAllResidues48
