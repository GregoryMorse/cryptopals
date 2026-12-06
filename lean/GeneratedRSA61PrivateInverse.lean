import GeneratedRSA61ExactReadout
import TwoPrimePowerRoundtrip
import RSA61PrivateInverseWork
import RSA61ManualPrivateCorrect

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

theorem selected_manual_private_inverse_with_work :
    ∃ (pairP pairQ : Nat × Nat) (exponent : Nat) (answer : Int),
      firstP = some pairP ∧ firstQ = some pairQ ∧
      powMod signature exponent
        (candidate baseP pairP * candidate baseQ pairQ) = message ∧
      exponent ≠ 3 ∧
      SubgroupArithmetic57.inverse exponent
        ((candidate baseP pairP - 1).lcm (candidate baseQ pairQ - 1)) =
          some answer ∧
      answer.toNat <
        (candidate baseP pairP - 1).lcm (candidate baseQ pairQ - 1) ∧
      (∀ value < candidate baseP pairP * candidate baseQ pairQ,
        powMod
          (powMod value exponent
            (candidate baseP pairP * candidate baseQ pairQ))
          answer.toNat
          (candidate baseP pairP * candidate baseQ pairQ) = value) ∧
      EuclidInverseWork.wrapperCost exponent
        ((candidate baseP pairP - 1).lcm (candidate baseQ pairQ - 1)) ≤
          810830637 := by
  obtain ⟨pairP, pairQ, exponent, foundP, foundQ, readout, coprime,
    notThree, canonical⟩ := selected_signature_exact
  have pPrime := admitted_prime baseP pairP 5 (firstP_sound pairP foundP)
  have qPrime := admitted_prime baseQ pairQ 2 (firstQ_sound pairQ foundQ)
  have different := selected_primes_distinct pairP pairQ foundP foundQ
  have pLower := admitted_width baseP pairP 5 (firstP_sound pairP foundP)
  have pPeriodLarge : 1 < candidate baseP pairP - 1 := by
    have powerLarge : 3 < 2 ^ 127 := by norm_num
    omega
  have periodPositive : 0 <
      (candidate baseP pairP - 1).lcm (candidate baseQ pairQ - 1) :=
    Nat.lcm_pos (Nat.sub_pos_of_lt pPrime.one_lt)
      (Nat.sub_pos_of_lt qPrime.one_lt)
  have periodLarge : 1 <
      (candidate baseP pairP - 1).lcm (candidate baseQ pairQ - 1) :=
    lt_of_lt_of_le pPeriodLarge
      (Nat.le_of_dvd periodPositive (Nat.dvd_lcm_left _ _))
  obtain ⟨answer, found, _, answerBound, roundtrip⟩ :=
    RSA61ManualPrivateCorrect.manual_private_roundtrip
      (candidate baseP pairP) (candidate baseQ pairQ) exponent
      pPrime qPrime different periodLarge coprime
  have work := RSA61PrivateInverseWork.selected_private_inverse_work_le
    pairP pairQ foundP foundQ exponent canonical
  exact ⟨pairP, pairQ, exponent, answer,
    foundP, foundQ, readout, notThree, found, answerBound,
    roundtrip, work⟩

end Cryptopals.GeneratedRSA61PrivateInverse
