import ConcreteECDSA61WholeMath
import ConcreteRSA61WholeMath
import ConcreteECDSA61ManualInverses
import ConcreteECDSA61InverseWork

set_option autoImplicit false
set_option Elab.async false

/-! One checked fixed-input mathematical endpoint for both duplicated
signature domains. The ECDSA and RSA copies share the same message hash.
This does not assert source-language equivalence or a complete work charge. -/
namespace Cryptopals.ConcreteChallenge61WholeMath

open Cryptopals.ConcreteDuplicateRSA61Inputs
open Cryptopals.ModularArithmetic
open Cryptopals.ConcreteDuplicateECDSA61Arithmetic
open Cryptopals.ConcreteECDSA61ManualInverses

def FixedResult : Prop :=
  ConcreteECDSA61WholeMath.Conditions ∧
  (hash + secret * r) * nonceInverse % order = s ∧
  hash * sInverse % order = u₁ ∧
  r * sInverse % order = u₂ ∧
  Cryptopals.SubgroupArithmetic57.inverse nonce order =
    some (nonceInverse : Int) ∧
  Cryptopals.SubgroupArithmetic57.inverse s order =
    some (sInverse : Int) ∧
  Cryptopals.SubgroupArithmetic57.inverse coefficient order =
    some (inverseCoefficient : Int) ∧
  Cryptopals.EuclidInverseWork.wrapperCost nonce order +
    4 * Cryptopals.EuclidInverseWork.wrapperCost s order +
    Cryptopals.EuclidInverseWork.wrapperCost coefficient order ≤ 612295182 ∧
  ConcreteDuplicateECDSA61Arithmetic.hash = message ∧
  p.Prime ∧ q.Prime ∧ p ≠ q ∧
  signature ^ exponent % (p * q) = message ∧
  exponent ≠ 3 ∧
  Cryptopals.SubgroupArithmetic57.inverse exponent
    ((p - 1).lcm (q - 1)) = some (privateExponent : Int) ∧
  ∀ value < p * q,
    powMod (powMod value exponent (p * q)) privateExponent (p * q) = value

theorem same_message :
    ConcreteDuplicateECDSA61Arithmetic.hash = message := rfl

theorem fixed_result : FixedResult := by
  unfold FixedResult
  obtain ⟨nonceManual, sManual, coefficientManual⟩ :=
    all_manual_inverse_outputs
  have coefficients := verification_coefficients_exact
  exact ⟨ConcreteECDSA61WholeMath.fixed_ecdsa_math,
    signing_formula, coefficients.1, coefficients.2,
    nonceManual, sManual, coefficientManual,
    ConcreteECDSA61InverseWork.six_inverse_work_le,
    same_message, p_prime, q_prime,
    ConcreteRSA61WholeMath.distinct_factors,
    ConcreteDuplicateRSA61.copied_signature_verifies,
    ConcreteDuplicateRSA61.public_key_is_different,
    ConcreteRSA61WholeMath.literal_manual_inverse,
    ConcreteRSA61WholeMath.literal_private_roundtrip⟩

/-! The two host solutions use fixed inputs and pinned replacement primes.
Their mathematical failure event is empty once the checked fixed result is
used; the separately studied generated-prime route has a different domain. -/
noncomputable def FixedBad : Finset Unit := by
  classical
  exact Finset.univ.filter fun _ => ¬FixedResult

theorem fixed_bad_empty : FixedBad = ∅ := by
  classical
  simp [FixedBad, fixed_result]

theorem fixed_failure_zero :
    ((FixedBad.card : Rat) / (Fintype.card Unit : Rat)) = 0 := by
  simp [fixed_bad_empty]

end Cryptopals.ConcreteChallenge61WholeMath
