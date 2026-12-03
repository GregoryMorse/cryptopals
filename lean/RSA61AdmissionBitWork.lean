import RSA61LowerPowerBitWork
import RSA61TrialBitWork

set_option autoImplicit false
set_option Elab.async false

/-! Bit-priced companion of the entire admission Boolean. The result
agrees with the source predicate. Charges all power families and all
trial-prime positions, including tests skipped by short circuiting;
candidate construction and Boolean administration are separate. -/
namespace Cryptopals.RSA61AdmissionBitWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open DuplicateRSA61TrialPrime
open ConcreteDuplicateRSA61Inputs (signature message)
open RSA61PowerBitWork
open RSA61LowerPowerBitWork
open RSA61TrialBitWork

def admittedBits (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) : Bool × Nat :=
  let factors := factorList base pair
  let n := candidate base pair
  let witnessFull := bitCountedPower lucasWitness (n - 1) n
  let witnessLower := lowerPassBits lucasWitness n factors
  let signatureFull := bitCountedPower signature (n - 1) n
  let messageFull := bitCountedPower message (n - 1) n
  let signatureLower := lowerPassBits signature n factors
  let messageLower := lowerPassBits message n factors
  let oldExponent := bitCountedPower signature 3 n
  let lucas := decide (2 ≤ n) && decide (n - 1 = factors.prod) &&
    factors.all trialPrime && decide (witnessFull.1 = 1) && witnessLower.1
  let result :=
    decide (2 ^ 127 ≤ n ∧ n < 2 ^ 128) &&
    decide (pair.1 ∉ base ∧ pair.2 ∉ base) &&
    lucas && decide (signatureFull.1 = 1) &&
    decide (messageFull.1 = 1) && signatureLower.1 &&
    messageLower.1 && decide (oldExponent.1 ≠ message % n)
  let cost :=
    witnessFull.2 + witnessLower.2 +
    signatureFull.2 + messageFull.2 +
    signatureLower.2 + messageLower.2 + oldExponent.2 +
    trialFactorBitWork factors
  (result, cost)

theorem admitted_bits_value (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) :
    (admittedBits base pair lucasWitness).1 =
      admitted base pair lucasWitness := by
  simp only [admittedBits, admitted,
    PracticalLucasAdmission61.validLucas,
    bit_counted_value, lower_pass_bits_value]

theorem admitted_bits_work_le (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat)
    (width : candidate base pair < 2 ^ 128)
    (factorLength : (factorList base pair).length = 9)
    (factorBound : ∀ factor ∈ factorList base pair, factor < 60001)
    (witnessBound : lucasWitness < 2 ^ 256) :
    (admittedBits base pair lucasWitness).2 ≤ 3973535400 := by
  let n := candidate base pair
  let factors := factorList base pair
  have positive : 0 < n := by
    dsimp only [n, candidate]
    omega
  have exponentWidth : n - 1 < 2 ^ 128 :=
    (Nat.sub_le n 1).trans_lt width
  have signatureWidth : signature < 2 ^ 256 := by decide
  have messageWidth : message < 2 ^ 256 := by decide
  have witnessFull := bit_counted_cost_le_128 lucasWitness (n - 1) n
    positive witnessBound exponentWidth width
  have signatureFull := bit_counted_cost_le_128 signature (n - 1) n
    positive signatureWidth exponentWidth width
  have messageFull := bit_counted_cost_le_128 message (n - 1) n
    positive messageWidth exponentWidth width
  have oldExponent := bit_counted_cost_le_128 signature 3 n
    positive signatureWidth (by norm_num) width
  have witnessLower := lower_pass_bits_work_le lucasWitness n factors
    positive witnessBound width
  have signatureLower := lower_pass_bits_work_le signature n factors
    positive signatureWidth width
  have messageLower := lower_pass_bits_work_le message n factors
    positive messageWidth width
  have factorTrial := trial_factor_bit_work_le factors factorBound
  have length : factors.length = 9 := factorLength
  rw [length] at witnessLower signatureLower messageLower factorTrial
  dsimp only [n, factors] at witnessFull signatureFull messageFull oldExponent witnessLower signatureLower messageLower factorTrial
  dsimp only [admittedBits]
  omega

end Cryptopals.RSA61AdmissionBitWork
