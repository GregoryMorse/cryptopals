import GeneratedRSA61ExactReadout
import TwoPrimePowerRoundtrip
import RSA61PrivateInverseWork

set_option autoImplicit false
set_option Elab.async false

/-! The selected public signature exponent has a canonical private
inverse that round-trips every residue, including nonunits. -/
namespace Cryptopals.GeneratedRSA61PrivateInverse

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61PrimeSeparation
open GeneratedRSA61ExactReadout
open ConcreteDuplicateRSA61Inputs (signature message)
open ModularArithmetic

theorem selected_private_inverse :
    ∃ (pairP pairQ : Nat × Nat) (exponent privateExponent : Nat),
      firstP = some pairP ∧ firstQ = some pairQ ∧
      powMod signature exponent
        (candidate baseP pairP * candidate baseQ pairQ) = message ∧
      exponent ≠ 3 ∧
      privateExponent <
        (candidate baseP pairP - 1).lcm (candidate baseQ pairQ - 1) ∧
      ∀ value < candidate baseP pairP * candidate baseQ pairQ,
        powMod
          (powMod value exponent
            (candidate baseP pairP * candidate baseQ pairQ))
          privateExponent
          (candidate baseP pairP * candidate baseQ pairQ) = value := by
  obtain ⟨pairP, pairQ, exponent, foundP, foundQ, readout, coprime, notThree, _⟩ :=
    selected_signature_exact
  have pPrime := admitted_prime baseP pairP 5 (firstP_sound pairP foundP)
  have qPrime := admitted_prime baseQ pairQ 2 (firstQ_sound pairQ foundQ)
  have different := selected_primes_distinct pairP pairQ foundP foundQ
  obtain ⟨privateExponent, property, _⟩ :=
    (TwoPrimePowerRoundtrip.canonical_inverse_iff
      (candidate baseP pairP) (candidate baseQ pairQ) exponent
      pPrime qPrime different).mpr coprime
  exact ⟨pairP, pairQ, exponent, privateExponent,
    foundP, foundQ, readout, notThree, property.1, property.2⟩

theorem selected_private_inverse_with_work :
    ∃ (pairP pairQ : Nat × Nat) (exponent privateExponent : Nat),
      firstP = some pairP ∧ firstQ = some pairQ ∧
      powMod signature exponent
        (candidate baseP pairP * candidate baseQ pairQ) = message ∧
      exponent ≠ 3 ∧
      privateExponent <
        (candidate baseP pairP - 1).lcm (candidate baseQ pairQ - 1) ∧
      (∀ value < candidate baseP pairP * candidate baseQ pairQ,
        powMod
          (powMod value exponent
            (candidate baseP pairP * candidate baseQ pairQ))
          privateExponent
          (candidate baseP pairP * candidate baseQ pairQ) = value) ∧
      EuclidInverseWork.wrapperCost exponent
        ((candidate baseP pairP - 1).lcm (candidate baseQ pairQ - 1)) ≤
          810830637 := by
  obtain ⟨pairP, pairQ, exponent, foundP, foundQ, readout, coprime,
    notThree, canonical⟩ := selected_signature_exact
  have pPrime := admitted_prime baseP pairP 5 (firstP_sound pairP foundP)
  have qPrime := admitted_prime baseQ pairQ 2 (firstQ_sound pairQ foundQ)
  have different := selected_primes_distinct pairP pairQ foundP foundQ
  obtain ⟨privateExponent, property, _⟩ :=
    (TwoPrimePowerRoundtrip.canonical_inverse_iff
      (candidate baseP pairP) (candidate baseQ pairQ) exponent
      pPrime qPrime different).mpr coprime
  have work := RSA61PrivateInverseWork.selected_private_inverse_work_le
    pairP pairQ foundP foundQ exponent canonical
  exact ⟨pairP, pairQ, exponent, privateExponent,
    foundP, foundQ, readout, notThree, property.1, property.2, work⟩

end Cryptopals.GeneratedRSA61PrivateInverse
