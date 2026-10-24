import LllWorkBound62
import Mathlib.LinearAlgebra.Matrix.AbsoluteValue
import Mathlib.Data.Nat.Factorial.Basic

set_option autoImplicit false

/-! An explicit polynomial bit-height bound for the initial integer LLL
potential, and thus polynomial swap/outer-iteration counts. This does not
yet bound every intermediate rational numerator and denominator. -/
namespace Cryptopals.LllInputHeight62

open LllReductionState62 LllGramDeterminant62 LllIntegerPotential62
open LllCompleteReduction62 LllWorkBound62
open scoped BigOperators

def bitBudget (m n height : Nat) : Nat := m * m * (m + n + 2 * height) + 1

theorem gram_entry_bound {m n count : Nat} (basis : Fin m → Fin n → Int)
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (bound : count ≤ m) (i j : Fin count) :
    |gram basis count bound i j| ≤ (n : Int) * (2 : Int) ^ (2 * height) := by
  calc
    |gram basis count bound i j| ≤ ∑ c : Fin n,
        |basis (i.castLE bound) c * basis (j.castLE bound) c| :=
      Finset.abs_sum_le_sum_abs _ _
    _ ≤ ∑ _c : Fin n, (2 : Int) ^ height * (2 : Int) ^ height := by
      apply Finset.sum_le_sum
      intro c _
      rw [abs_mul]
      exact mul_le_mul (entries _ _) (entries _ _) (abs_nonneg _) (by positivity)
    _ = (n : Int) * (2 : Int) ^ (2 * height) := by
      simp only [Finset.sum_const, Finset.card_univ, Fintype.card_fin, nsmul_eq_mul]
      rw [← pow_add]
      congr 2
      omega

theorem factorial_binary_bound (count m : Nat) (bound : count ≤ m) :
    (count.factorial : Int) ≤ (2 : Int) ^ (m * count) := by
  have natural : count.factorial ≤ (2 ^ m) ^ count :=
    le_trans (Nat.factorial_le_pow count)
      (Nat.pow_le_pow_left (le_trans bound (Nat.le_of_lt m.lt_two_pow_self)) count)
  rw [← pow_mul] at natural
  exact_mod_cast natural

theorem gram_entry_binary_bound {m n count : Nat} (basis : Fin m → Fin n → Int)
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (bound : count ≤ m) (i j : Fin count) :
    |gram basis count bound i j| ≤ (2 : Int) ^ (n + 2 * height) := by
  have dimension : (n : Int) ≤ (2 : Int) ^ n := by exact_mod_cast (Nat.le_of_lt n.lt_two_pow_self)
  calc
    _ ≤ (n : Int) * (2 : Int) ^ (2 * height) := gram_entry_bound basis height entries bound i j
    _ ≤ (2 : Int) ^ n * (2 : Int) ^ (2 * height) :=
      mul_le_mul_of_nonneg_right dimension (by positivity)
    _ = _ := (pow_add _ _ _).symm

theorem gram_determinant_binary_bound {m n count : Nat} (basis : Fin m → Fin n → Int)
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (bound : count ≤ m) :
    |(gram basis count bound).det| ≤ (2 : Int) ^ (m * (m + n + 2 * height)) := by
  have determinant : |(gram basis count bound).det| ≤
      (count.factorial : Int) * ((2 : Int) ^ (n + 2 * height)) ^ count := by
    simpa only [AbsoluteValue.abs_apply, Fintype.card_fin, nsmul_eq_mul] using
      (Matrix.det_le (abv := AbsoluteValue.abs)
        (gram_entry_binary_bound basis height entries bound))
  calc
    _ ≤ (count.factorial : Int) * ((2 : Int) ^ (n + 2 * height)) ^ count := determinant
    _ ≤ (2 : Int) ^ (m * count) * ((2 : Int) ^ (n + 2 * height)) ^ count :=
      mul_le_mul_of_nonneg_right (factorial_binary_bound count m bound) (by positivity)
    _ = (2 : Int) ^ (count * (m + n + 2 * height)) := by
      rw [← pow_mul, ← pow_add]
      congr 1
      ring
    _ ≤ (2 : Int) ^ (m * (m + n + 2 * height)) := by
      exact pow_le_pow_right₀ (by norm_num) (Nat.mul_le_mul_right _ bound)

theorem integer_potential_binary_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (height : Nat) (entries : ∀ i j, |state.basis i j| ≤ (2 : Int) ^ height) :
    integerPotential state ≤ (2 : Int) ^ (m * m * (m + n + 2 * height)) := by
  unfold integerPotential
  calc
    _ ≤ ∏ _i : Fin m, (2 : Int) ^ (m * (m + n + 2 * height)) := by
      apply Finset.prod_le_prod₀
      · intro i _
        exact le_of_lt (determinant_positive state valid (by omega))
      · intro i _
        exact le_trans (le_abs_self _) (gram_determinant_binary_bound state.basis height entries (by omega))
    _ = (2 : Int) ^ (m * m * (m + n + 2 * height)) := by
      simp only [Finset.prod_const, Finset.card_univ, Fintype.card_fin, ← pow_mul]
      congr 1
      ring

theorem potential_bit_budget {m n : Nat} (state : State m n) (valid : Valid state)
    (height : Nat) (entries : ∀ i j, |state.basis i j| ≤ (2 : Int) ^ height) :
    rationalPotential state < (2 : Rat) ^ bitBudget m n height := by
  have strict : integerPotential state < (2 : Int) ^ bitBudget m n height := by
    apply lt_of_le_of_lt (integer_potential_binary_bound state valid height entries)
    unfold bitBudget
    rw [pow_succ]
    have positive : (0 : Int) < 2 ^ (m * m * (m + n + 2 * height)) := by positivity
    linarith
  rw [← integer_potential_cast state valid]
  exact_mod_cast strict

theorem reduction_polynomial_iteration_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    (reduceIndependent basis independent).iterations ≤ m - 1 + 200 * bitBudget m n height := by
  exact reduction_bit_bound basis independent _
    (potential_bit_budget _ (LllStateInitialization62.initialized_valid basis independent) height entries)

end Cryptopals.LllInputHeight62
