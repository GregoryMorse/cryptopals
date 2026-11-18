import TrialPrimeDivisors63
import Mathlib.Data.Nat.Factorization.Basic

set_option autoImplicit false

/-! Count the exact divisions in the existing trial-divisor stripping loop.
The same recursive pass returns the exponent and the remaining cofactor. -/
namespace Cryptopals.TrialPrimePowers

open TrialPrimeDivisors63 (strip strip_positive strip_not_divisible)

structure Result where
  cofactor : Nat
  exponent : Nat

def remove (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) : Result :=
  if active : value ≠ 0 ∧ value % divisor = 0 then
    let result := remove divisor two (value / divisor)
    ⟨result.cofactor, result.exponent + 1⟩
  else ⟨value, 0⟩
  termination_by value
  decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero active.1) (by omega)

theorem remove_cofactor (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) :
    (remove divisor two value).cofactor = strip divisor two value := by
  rw [remove, strip]
  split
  · exact remove_cofactor divisor two (value / divisor)
  · rfl
  termination_by value
  decreasing_by apply Nat.div_lt_self <;> omega

theorem remove_reconstruct (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) :
    value = divisor ^ (remove divisor two value).exponent * (remove divisor two value).cofactor := by
  rw [remove]
  split
  · rename_i active
    let next := remove divisor two (value / divisor)
    change value = divisor ^ (next.exponent + 1) * next.cofactor
    calc
      value = divisor * (value / divisor) := (Nat.mul_div_cancel' (Nat.dvd_of_mod_eq_zero active.2)).symm
      _ = divisor * (divisor ^ next.exponent * next.cofactor) :=
        congrArg (divisor * ·) (remove_reconstruct divisor two (value / divisor))
      _ = _ := by rw [pow_succ]; ac_rfl
  · simp
  termination_by value
  decreasing_by apply Nat.div_lt_self <;> omega

theorem remove_positive (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) (positive : 0 < value) :
    0 < (remove divisor two value).cofactor := by
  rw [remove_cofactor]
  exact strip_positive divisor two value positive

theorem remove_not_divisible (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) (positive : 0 < value) :
    ¬divisor ∣ (remove divisor two value).cofactor := by
  rw [remove_cofactor]
  exact strip_not_divisible divisor two value positive

theorem remove_exponent_iff (divisor : Nat) (two : 2 ≤ divisor) (value k : Nat) (positive : 0 < value) :
    divisor ^ k ∣ value ↔ k ≤ (remove divisor two value).exponent := by
  let result := remove divisor two value
  have reconstruct : value = divisor ^ result.exponent * result.cofactor := remove_reconstruct divisor two value
  have remaining := remove_not_divisible divisor two value positive
  constructor
  · intro divides
    by_contra larger
    have nextDivides : divisor ^ (result.exponent + 1) ∣ value :=
      (Nat.pow_dvd_pow divisor (by change ¬k ≤ result.exponent at larger; omega)).trans divides
    rw [pow_succ, reconstruct] at nextDivides
    exact remaining (Nat.dvd_of_mul_dvd_mul_left (Nat.pow_pos (by omega : 0 < divisor)) nextDivides)
  · intro bounded
    rw [reconstruct]
    exact (Nat.pow_dvd_pow divisor bounded).trans (Nat.dvd_mul_right _ _)

theorem remove_prime_exponent (prime value : Nat) (primeProof : prime.Prime) (positive : 0 < value) :
    (remove prime primeProof.two_le value).exponent = value.factorization prime := by
  let exponent := (remove prime primeProof.two_le value).exponent
  have throughLoop (k : Nat) : prime ^ k ∣ value ↔ k ≤ exponent :=
    remove_exponent_iff prime primeProof.two_le value k positive
  have throughFactorization (k : Nat) : prime ^ k ∣ value ↔ k ≤ value.factorization prime :=
    primeProof.pow_dvd_iff_le_factorization (Nat.ne_of_gt positive)
  exact Nat.le_antisymm ((throughFactorization exponent).mp ((throughLoop exponent).mpr (Nat.le_refl _)))
    ((throughLoop _).mp ((throughFactorization _).mpr (Nat.le_refl _)))

theorem remove_preserves_other_exponents (prime value other : Nat) (primeProof : prime.Prime)
    (positive : 0 < value) (different : other ≠ prime) :
    (remove prime primeProof.two_le value).cofactor.factorization other = value.factorization other := by
  let result := remove prime primeProof.two_le value
  have cofactorPositive := remove_positive prime primeProof.two_le value positive
  have powerNonzero : prime ^ result.exponent ≠ 0 := pow_ne_zero _ primeProof.ne_zero
  have otherZero : (prime ^ result.exponent).factorization other = 0 := by
    rw [primeProof.factorization_pow, Finsupp.single_eq_of_ne different]
  calc
    _ = (prime ^ result.exponent * result.cofactor).factorization other := by
      rw [Nat.factorization_mul powerNonzero (Nat.ne_of_gt cofactorPositive), Finsupp.add_apply, otherZero, zero_add]
    _ = value.factorization other := congrArg (fun n : Nat => n.factorization other)
      (remove_reconstruct prime primeProof.two_le value).symm

theorem remove_division_bound (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) (positive : 0 < value) :
    2 ^ (remove divisor two value).exponent ≤ value := by
  let result := remove divisor two value
  have remaining := remove_positive divisor two value positive
  calc
    _ ≤ divisor ^ result.exponent := Nat.pow_le_pow_left two _
    _ ≤ divisor ^ result.exponent * result.cofactor := by
      simpa only [Nat.mul_one] using Nat.mul_le_mul_left (divisor ^ result.exponent) (Nat.succ_le_of_lt remaining)
    _ = value := (remove_reconstruct divisor two value).symm

end Cryptopals.TrialPrimePowers
