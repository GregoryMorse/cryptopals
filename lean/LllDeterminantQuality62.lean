import LllQualityRows62
import Mathlib.Algebra.Order.BigOperators.GroupWithZero.Finset

set_option autoImplicit false

/-! Prefix/full Gram-determinant quality bounds. Squared norms and raised
powers state the classical volume/first-vector bounds without irrational
roots, including rectangular bases and the empty product. -/
namespace Cryptopals.LllDeterminantQuality62

open LllReductionState62 LllGramSchmidtUpdates62 LllReducedPrefix62
open LllQualityNorms62 LllQualityRows62 LllGramDeterminant62
open scoped BigOperators

theorem index_sum_doubled (count : Nat) : 2 * (∑ i : Fin count, i.val) = count * (count - 1) := by
  induction count with
  | zero => simp
  | succ count ih =>
    rw [Fin.sum_univ_castSucc]
    simp only [Fin.val_castSucc, Fin.val_last, Nat.add_sub_cancel]
    have identity : count * (count - 1) + 2 * count = (count + 1) * count := by
      cases count with
      | zero => norm_num
      | succ count => simp only [Nat.add_sub_cancel]; ring
    nlinarith

theorem index_sum (count : Nat) : (∑ i : Fin count, i.val) = count * (count - 1) / 2 := by
  have doubled := index_sum_doubled count
  omega

theorem power_product (count : Nat) : (∏ i : Fin count, alpha ^ i.val) = alpha ^ (count * (count - 1) / 2) := by
  rw [Finset.prod_pow_eq_pow_sum, index_sum]

theorem weighted_prefix_product {m n count : Nat} (state : State m n) (valid : Valid state) (bounded : count ≤ m) :
    (∏ i : Fin count, alpha ^ i.val * state.norms (i.castLE bounded)) =
      alpha ^ (count * (count - 1) / 2) * ((gram state.basis count bounded).det : Rat) := by
  rw [Finset.prod_mul_distrib, power_product, ← determinant_eq_norm_product state valid bounded]

theorem prefix_row_product {m n count : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (bounded : count ≤ m) :
    (∏ i : Fin count, norm (rationalize (state.basis (i.castLE bounded)))) ≤
      alpha ^ (count * (count - 1) / 2) * ((gram state.basis count bounded).det : Rat) := by
  calc
    _ ≤ ∏ i : Fin count, alpha ^ i.val * state.norms (i.castLE bounded) := by
      apply Finset.prod_le_prod₀
      · intro i _
        exact norm_nonnegative _
      · intro i _
        exact row_norm_bound state valid reduced (i.castLE bounded)
    _ = _ := weighted_prefix_product state valid bounded

theorem prefix_first_power {m n count : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (bounded : count ≤ m) (first : Fin m) (zero : first.val = 0) :
    norm (rationalize (state.basis first)) ^ count ≤
      alpha ^ (count * (count - 1) / 2) * ((gram state.basis count bounded).det : Rat) := by
  have each (i : Fin count) : norm (rationalize (state.basis first)) ≤ alpha ^ i.val * state.norms (i.castLE bounded) := by
    have order : first ≤ i.castLE bounded := by change first.val ≤ i.val; omega
    have chain := pairwise_norms state valid reduced first (i.castLE bounded) order
    rw [first_row_norm state valid first zero]
    simpa only [zero, Nat.sub_zero, Fin.val_castLE] using chain
  calc
    _ = ∏ _i : Fin count, norm (rationalize (state.basis first)) := by simp
    _ ≤ ∏ i : Fin count, alpha ^ i.val * state.norms (i.castLE bounded) := by
      exact Finset.prod_le_prod₀ (fun _ _ => norm_nonnegative (rationalize (state.basis first))) (fun i _ => each i)
    _ = _ := weighted_prefix_product state valid bounded

theorem full_row_product {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state) :
    (∏ i : Fin m, norm (rationalize (state.basis i))) ≤
      alpha ^ (m * (m - 1) / 2) * ((gram state.basis m le_rfl).det : Rat) := by
  have self (i : Fin m) : i.castLE (le_refl m) = i := Fin.ext rfl
  simpa only [self] using prefix_row_product state valid reduced (le_refl m)

theorem full_first_power {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (first : Fin m) (zero : first.val = 0) :
    norm (rationalize (state.basis first)) ^ m ≤
      alpha ^ (m * (m - 1) / 2) * ((gram state.basis m le_rfl).det : Rat) :=
  prefix_first_power state valid reduced le_rfl first zero

end Cryptopals.LllDeterminantQuality62
