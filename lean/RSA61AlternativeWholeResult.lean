import ConcreteRSA61WholeMath
import GeneratedRSA61PrivateInverse
import RSA61GeneratedPinnedDisjoint

set_option autoImplicit false
set_option Elab.async false

/-! The pinned and generated RSA replacements are different prime pairs,
but both satisfy the same complete mathematical postcondition. Equality
of their keys is not needed to join their correctness claims. -/
namespace Cryptopals.RSA61AlternativeWholeResult

open Cryptopals.ModularArithmetic
open Cryptopals.ConcreteDuplicateRSA61Inputs
open Cryptopals.GeneratedRSA61Search
open Cryptopals.GeneratedRSA61SearchAdmission
open Cryptopals.GeneratedRSA61PrimeSeparation
open Cryptopals.EuclidInverseWork

def ValidReplacement (left right publicExponent : Nat)
    (privateExponent : Int) : Prop :=
  left.Prime ∧ right.Prime ∧ left ≠ right ∧
  publicExponent ≠ 3 ∧
  signature ^ publicExponent % (left * right) = message ∧
  Cryptopals.SubgroupArithmetic57.inverse publicExponent
    ((left - 1).lcm (right - 1)) = some privateExponent ∧
  privateExponent.toNat < (left - 1).lcm (right - 1) ∧
  ∀ value < left * right,
    powMod (powMod value publicExponent (left * right))
      privateExponent.toNat (left * right) = value

theorem pinned_valid : ValidReplacement p q exponent privateExponent := by
  unfold ValidReplacement
  exact ⟨p_prime, q_prime,
    Cryptopals.ConcreteRSA61WholeMath.distinct_factors,
    Cryptopals.ConcreteDuplicateRSA61.public_key_is_different,
    Cryptopals.ConcreteDuplicateRSA61.copied_signature_verifies,
    Cryptopals.ConcreteRSA61WholeMath.literal_manual_inverse,
    by decide +kernel,
    by simpa only [Int.toNat_natCast] using
      Cryptopals.ConcreteRSA61WholeMath.literal_private_roundtrip⟩

theorem generated_valid :
    ∃ (pairP pairQ : Nat × Nat) (publicExponent : Nat)
      (privateExponent : Int),
      firstP = some pairP ∧ firstQ = some pairQ ∧
      ValidReplacement (candidate baseP pairP) (candidate baseQ pairQ)
        publicExponent privateExponent ∧
      wrapperCost publicExponent
        ((candidate baseP pairP - 1).lcm
          (candidate baseQ pairQ - 1)) ≤ 810830637 := by
  obtain ⟨pairP, pairQ, publicExponent, privateExponent,
    foundP, foundQ, readout, notThree, inverse, privateBound,
    roundtrip, work⟩ :=
    Cryptopals.GeneratedRSA61PrivateInverse.selected_manual_private_inverse_with_work
  have leftPrime := admitted_prime baseP pairP 5
    (firstP_sound pairP foundP)
  have rightPrime := admitted_prime baseQ pairQ 2
    (firstQ_sound pairQ foundQ)
  have different := selected_primes_distinct pairP pairQ foundP foundQ
  have generatedReadout :
      signature ^ publicExponent %
        (candidate baseP pairP * candidate baseQ pairQ) = message :=
    (powMod_eq signature publicExponent
      (candidate baseP pairP * candidate baseQ pairQ)).symm.trans readout
  exact ⟨pairP, pairQ, publicExponent, privateExponent,
    foundP, foundQ,
    ⟨leftPrime, rightPrime, different, notThree,
      generatedReadout, inverse, privateBound, roundtrip⟩,
    work⟩

theorem both_routes_valid :
    ValidReplacement p q exponent privateExponent ∧
    (∃ (pairP pairQ : Nat × Nat) (publicExponent : Nat)
      (privateExponent : Int),
      firstP = some pairP ∧ firstQ = some pairQ ∧
      ValidReplacement (candidate baseP pairP) (candidate baseQ pairQ)
        publicExponent privateExponent ∧
      wrapperCost publicExponent
        ((candidate baseP pairP - 1).lcm
          (candidate baseQ pairQ - 1)) ≤ 810830637) :=
  ⟨pinned_valid, generated_valid⟩

end Cryptopals.RSA61AlternativeWholeResult
