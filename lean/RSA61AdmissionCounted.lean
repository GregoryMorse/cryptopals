import RSA61LowerPowerWork
import RSA61SieveWork

set_option autoImplicit false
set_option Elab.async false

/-! Counted companion of the complete RSA candidate-admission Boolean.
Its result is exactly the source predicate. Its conservative charge
includes all seven power-test families and all factor trial positions,
including work skipped by short circuiting. -/
namespace Cryptopals.RSA61AdmissionCounted

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open DuplicateRSA61TrialPrime
open ModularArithmetic
open ConcreteDuplicateRSA61Inputs (signature message)

def trialFactorWork (factors : List Nat) : Nat :=
  (factors.map RSA61SieveWork.trialPrice).sum

theorem trial_factor_work_le (factors : List Nat)
    (bounded : ∀ factor ∈ factors, factor < 60001) :
    trialFactorWork factors ≤ factors.length * 246 := by
  induction factors with
  | nil => simp [trialFactorWork]
  | cons factor rest ih =>
      have head := RSA61SieveWork.trial_price_le_246 factor
        (bounded factor (by simp))
      have tail := ih (fun x inside => bounded x (by simp [inside]))
      simp only [trialFactorWork] at tail
      simp only [trialFactorWork, List.map_cons, List.sum_cons,
        List.length_cons, Nat.succ_mul]
      omega

def admittedCounted (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) : Bool × Nat :=
  let factors := factorList base pair
  let n := candidate base pair
  let witnessFull := GroupEntry.countedPower lucasWitness (n - 1) n
  let witnessLower := RSA61LowerPowerWork.lowerPassCounted lucasWitness n factors
  let signatureFull := GroupEntry.countedPower signature (n - 1) n
  let messageFull := GroupEntry.countedPower message (n - 1) n
  let signatureLower := RSA61LowerPowerWork.lowerPassCounted signature n factors
  let messageLower := RSA61LowerPowerWork.lowerPassCounted message n factors
  let oldExponent := GroupEntry.countedPower signature 3 n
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
    trialFactorWork factors
  (result, cost)

theorem admitted_counted_value (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) :
    (admittedCounted base pair lucasWitness).1 =
      admitted base pair lucasWitness := by
  simp only [admittedCounted, admitted,
    PracticalLucasAdmission61.validLucas,
    GroupEntry.counted_value, RSA61LowerPowerWork.lower_pass_value]

theorem admitted_counted_work_le (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat)
    (width : candidate base pair < 2 ^ 128)
    (factorLength : (factorList base pair).length = 9)
    (factorBound : ∀ factor ∈ factorList base pair, factor < 60001) :
    (admittedCounted base pair lucasWitness).2 ≤ 10150 := by
  let n := candidate base pair
  let factors := factorList base pair
  have exponentWidth : n - 1 < 2 ^ 128 :=
    (Nat.sub_le n 1).trans_lt width
  have witnessFull := RSA61PowWork.counted_pow_128
    lucasWitness (n - 1) n exponentWidth
  have signatureFull := RSA61PowWork.counted_pow_128
    signature (n - 1) n exponentWidth
  have messageFull := RSA61PowWork.counted_pow_128
    message (n - 1) n exponentWidth
  have oldExponent := RSA61PowWork.counted_pow_128 signature 3 n (by decide)
  have witnessLower := RSA61LowerPowerWork.lower_pass_work_le
    lucasWitness n factors width
  have signatureLower := RSA61LowerPowerWork.lower_pass_work_le
    signature n factors width
  have messageLower := RSA61LowerPowerWork.lower_pass_work_le
    message n factors width
  have factorTrial := trial_factor_work_le factors factorBound
  have length : factors.length = 9 := factorLength
  rw [length] at witnessLower signatureLower messageLower factorTrial
  dsimp only [n, factors] at witnessFull signatureFull messageFull oldExponent witnessLower signatureLower messageLower factorTrial
  dsimp only [admittedCounted]
  omega

end Cryptopals.RSA61AdmissionCounted
