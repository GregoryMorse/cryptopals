import ConcreteECDSA61WholeMath
import ConcreteRSA61WholeMath

set_option autoImplicit false
set_option Elab.async false

/-! One checked fixed-input mathematical endpoint for both duplicated
signature domains. The ECDSA and RSA copies share the same message hash.
This does not assert source-language equivalence or a complete work charge. -/
namespace Cryptopals.ConcreteChallenge61WholeMath

open Cryptopals.ConcreteDuplicateRSA61Inputs
open Cryptopals.ModularArithmetic

def FixedResult : Prop :=
  ConcreteECDSA61WholeMath.Conditions ∧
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
  exact ⟨ConcreteECDSA61WholeMath.fixed_ecdsa_math,
    same_message, p_prime, q_prime,
    ConcreteRSA61WholeMath.distinct_factors,
    ConcreteDuplicateRSA61.copied_signature_verifies,
    ConcreteDuplicateRSA61.public_key_is_different,
    ConcreteRSA61WholeMath.literal_manual_inverse,
    ConcreteRSA61WholeMath.literal_private_roundtrip⟩

end Cryptopals.ConcreteChallenge61WholeMath