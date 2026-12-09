import PaddingPublicEarlyAllResidues48
import PaddingBlindingSelect48
import TwoPrimePowerRoundtrip

set_option autoImplicit false

namespace Cryptopals.PaddingPublicFactorSelection48

open PaddingPublicEarlyAllResidues48 PaddingBlindingSelect48
open PaddingUnitPermutation48 PaddingAllResidues48
open ModularArithmetic TwoPrimePowerRoundtrip

/-- The client passes only a public ciphertext, exponent, factor and modulus
    to the prefix callback. The unit test is public integer arithmetic. -/
def observableFactorGood (ciphertext exponent modulus _bound : Nat)
    (prefixOracle : Nat → Bool) (factor : Fin modulus) : Bool :=
  let masked := publicMaskedCiphertext ciphertext factor.val exponent modulus
  prefixOracle masked && decide (Nat.Coprime masked modulus)

def observableGoodIndices (ciphertext exponent modulus bound draws : Nat)
    (prefixOracle : Nat → Bool) (words : Fin draws → Fin modulus) :
    Finset (Fin draws) :=
  Finset.univ.filter (fun index =>
    observableFactorGood ciphertext exponent modulus bound
      prefixOracle (words index) = true)

def firstObservableGoodIndex (ciphertext exponent modulus bound draws : Nat)
    (prefixOracle : Nat → Bool) (words : Fin draws → Fin modulus) :
    Option (Fin draws) :=
  let candidates := observableGoodIndices ciphertext exponent modulus bound
    draws prefixOracle words
  if h : candidates.Nonempty then some (candidates.min' h) else none

theorem observable_factor_good_iff_unit_prefix
    (message exponent modulus bound : Nat) (factor : Fin modulus)
    (prefixOracle : Nat → Bool)
    (positiveExponent : 0 < exponent)
    (honest : ∀ target : Fin modulus,
      prefixOracle (powMod target.val exponent modulus) =
        decide (2 * bound ≤ target.val ∧ target.val < 3 * bound)) :
    observableFactorGood (powMod message exponent modulus) exponent modulus
      bound prefixOracle factor = true ↔
      UnitPrefix bound modulus (multiplyResidue message modulus factor) := by
  let target := multiplyResidue message modulus factor
  have masked : publicMaskedCiphertext (powMod message exponent modulus)
      factor.val exponent modulus = powMod target.val exponent modulus :=
    public_masked_ciphertext_eq_power message factor.val exponent modulus
  simp only [observableFactorGood, masked, Bool.and_eq_true,
    honest target, decide_eq_true_eq]
  rw [observed_unit_iff target.val exponent modulus positiveExponent]
  change ((2 * bound ≤ target.val ∧ target.val < 3 * bound) ∧
      Nat.Coprime target.val modulus) ↔
        (2 * bound ≤ target.val ∧ target.val < 3 * bound ∧
          Nat.Coprime target.val modulus)
  tauto

theorem observable_good_indices_eq
    (message exponent modulus bound draws : Nat)
    (prefixOracle : Nat → Bool) (words : Fin draws → Fin modulus)
    (positiveExponent : 0 < exponent)
    (honest : ∀ target : Fin modulus,
      prefixOracle (powMod target.val exponent modulus) =
        decide (2 * bound ≤ target.val ∧ target.val < 3 * bound)) :
    observableGoodIndices (powMod message exponent modulus) exponent modulus
      bound draws prefixOracle words =
        goodIndices message bound modulus draws words := by
  classical
  ext index
  simp only [observableGoodIndices, goodIndices, Finset.mem_filter,
    Finset.mem_univ, true_and]
  exact observable_factor_good_iff_unit_prefix message exponent modulus bound
    (words index) prefixOracle positiveExponent honest

theorem first_observable_eq_hidden
    (message exponent modulus bound draws : Nat)
    (prefixOracle : Nat → Bool) (words : Fin draws → Fin modulus)
    (positiveExponent : 0 < exponent)
    (honest : ∀ target : Fin modulus,
      prefixOracle (powMod target.val exponent modulus) =
        decide (2 * bound ≤ target.val ∧ target.val < 3 * bound)) :
    firstObservableGoodIndex (powMod message exponent modulus) exponent modulus
      bound draws prefixOracle words =
        firstGoodIndex message bound modulus draws words := by
  classical
  unfold firstObservableGoodIndex firstGoodIndex
  rw [observable_good_indices_eq message exponent modulus bound draws
    prefixOracle words positiveExponent honest]

/-- This models an honest service; the public selector receives the callback
    and never receives its private exponent. -/
def decryptionPrefixOracle (p q _exponent inverseExponent bound : Nat)
    (ciphertext : Nat) : Bool :=
  decide (2 * bound ≤ powMod ciphertext inverseExponent (p * q) ∧
    powMod ciphertext inverseExponent (p * q) < 3 * bound)

theorem decryption_prefix_honest
    (p q exponent inverseExponent bound : Nat)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (target : Fin (p * q)) :
    decryptionPrefixOracle p q exponent inverseExponent bound
      (powMod target.val exponent (p * q)) =
        decide (2 * bound ≤ target.val ∧ target.val < 3 * bound) := by
  have roundtrip := ((roundtrip_iff p q exponent inverseExponent hp hq
    different exponentPositive inversePositive).mpr key) target.val target.isLt
  simp [decryptionPrefixOracle, roundtrip]

theorem first_public_service_factor_eq_hidden
    (message p q exponent inverseExponent bound draws : Nat)
    (words : Fin draws → Fin (p * q))
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)]) :
    firstObservableGoodIndex (powMod message exponent (p * q)) exponent
      (p * q) bound draws
      (decryptionPrefixOracle p q exponent inverseExponent bound) words =
        firstGoodIndex message bound (p * q) draws words := by
  exact first_observable_eq_hidden message exponent (p * q) bound draws
    (decryptionPrefixOracle p q exponent inverseExponent bound) words
    exponentPositive
    (decryption_prefix_honest p q exponent inverseExponent bound hp hq
      different exponentPositive inversePositive key)

end Cryptopals.PaddingPublicFactorSelection48
