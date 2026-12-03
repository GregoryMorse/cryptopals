import RSA61AdmissionCounted
import RSA61ModMultiplyBitWork

set_option autoImplicit false
set_option Elab.async false

/-! Conservatively price every possible small-divisor trial position,
including positions skipped by the source's Boolean short circuit. -/
namespace Cryptopals.RSA61TrialBitWork

open EuclideanWorkBound
open RSA61SieveWork
open RSA61AdmissionCounted

def trialFactorBitWork (factors : List Nat) : Nat :=
  (factors.map (fun factor => trialPrice factor * 1100)).sum

theorem divisor_step_price (factor divisor : Nat)
    (factorBound : factor < 60001)
    (divisorBound : divisor < trialPrice factor) :
    divisionCharge factor divisor + 11 ≤ 1100 := by
  have root := trial_price_le_246 factor factorBound
  have factorWidth : factor < 2 ^ 16 := by omega
  have divisorWidth : divisor < 2 ^ 16 := by omega
  have work := division_charge_bound factor divisor 16 factorWidth divisorWidth
  norm_num at work
  omega

theorem trial_factor_bit_work_eq (factors : List Nat) :
    trialFactorBitWork factors = trialFactorWork factors * 1100 := by
  induction factors with
  | nil => simp [trialFactorBitWork, trialFactorWork]
  | cons factor rest ih =>
      simp only [trialFactorBitWork, trialFactorWork] at ih
      simp only [trialFactorBitWork, trialFactorWork, List.map_cons,
        List.sum_cons]
      rw [ih]
      ring

theorem trial_factor_bit_work_le (factors : List Nat)
    (bounded : ∀ factor ∈ factors, factor < 60001) :
    trialFactorBitWork factors ≤ factors.length * 270600 := by
  rw [trial_factor_bit_work_eq]
  have work := trial_factor_work_le factors bounded
  omega

end Cryptopals.RSA61TrialBitWork
