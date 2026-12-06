import ConcreteDuplicateRSA61
import RSA61ManualPrivateCorrect

set_option autoImplicit false
set_option Elab.async false

/-! Strengthen the fixed Challenge 61 replacement RSA result from one
message to every residue, and identify the handwritten Euclid inverse
with the published private exponent. -/
namespace Cryptopals.ConcreteRSA61WholeMath

open Cryptopals.ConcreteDuplicateRSA61Inputs
open Cryptopals.TwoPrimePowerRoundtrip
open Cryptopals.RSA61PrivateInverseWork
open Cryptopals.RSA61ManualPrivateCorrect
open Cryptopals.ModularArithmetic

theorem distinct_factors : p ≠ q := by decide

theorem literal_private_roundtrip :
    ∀ value < p * q,
      powMod (powMod value exponent (p * q)) privateExponent (p * q) = value := by
  have inverseLaw : exponent * privateExponent ≡ 1
      [MOD (p - 1).lcm (q - 1)] := by
    change exponent * privateExponent % (p - 1).lcm (q - 1) =
      1 % (p - 1).lcm (q - 1)
    exact private_inverse_mod_lcm
  exact (roundtrip_iff p q exponent privateExponent p_prime q_prime
    distinct_factors (by decide) (by decide)).mpr inverseLaw

theorem literal_manual_inverse :
    Cryptopals.SubgroupArithmetic57.inverse exponent
      ((p - 1).lcm (q - 1)) = some (privateExponent : Int) := by
  have periodLarge : 1 < period p q := by decide +kernel
  obtain ⟨answer, found, nonnegative, answerBound, roundtrip⟩ :=
    manual_private_roundtrip p q exponent p_prime q_prime
      distinct_factors periodLarge
      ConcreteDuplicateRSA61.replacement_exponent_coprime_period
  obtain ⟨canonical, _, unique⟩ :=
    (canonical_inverse_iff p q exponent p_prime q_prime
      distinct_factors).mpr
      ConcreteDuplicateRSA61.replacement_exponent_coprime_period
  have literalBound : privateExponent < period p q := by decide +kernel
  have answerEq : answer.toNat = privateExponent :=
    (unique answer.toNat ⟨answerBound, roundtrip⟩).trans
      (unique privateExponent ⟨literalBound, literal_private_roundtrip⟩).symm
  have answerInt : answer = (privateExponent : Int) := by
    have cast : (answer.toNat : Int) = answer :=
      Int.toNat_of_nonneg nonnegative
    exact cast.symm.trans (congrArg (fun n : Nat => (n : Int)) answerEq)
  simpa only [period, answerInt] using found

end Cryptopals.ConcreteRSA61WholeMath