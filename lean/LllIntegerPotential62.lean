import LllGramDeterminant62
import LllIteration62

set_option autoImplicit false

/-! The global LLL potential is a positive integer, not merely a decreasing
rational. Its exact swap ratio is the one used by the source Lovasz test. -/
namespace Cryptopals.LllIntegerPotential62

open LllReductionState62 LllGramDeterminant62 LllAdjacentSwap62
open LllDescendingReduction62 LllIteration62
open scoped BigOperators

def prefixNorm {m n : Nat} (state : State m n) (count : Nat) : Rat :=
  ∏ i ∈ Finset.univ.filter (fun i : Fin m => i.val < count), state.norms i

def rationalPotential {m n : Nat} (state : State m n) : Rat :=
  ∏ i : Fin m, prefixNorm state (i.val + 1)

def integerPotential {m n : Nat} (state : State m n) : Int :=
  ∏ i : Fin m, (gram state.basis (i.val + 1) (by omega)).det

def potential {m n : Nat} (state : State m n) : Nat := (integerPotential state).toNat

theorem integer_potential_cast {m n : Nat} (state : State m n) (valid : Valid state) :
    (integerPotential state : Rat) = rationalPotential state := by
  simp only [integerPotential, Int.cast_prod, determinant_eq_norm_product state valid,
    prefix_product, rationalPotential, prefixNorm]

theorem integer_potential_positive {m n : Nat} (state : State m n) (valid : Valid state) :
    0 < integerPotential state := by
  exact Finset.prod_pos (fun i _ => determinant_positive state valid (by omega))

theorem potential_cast {m n : Nat} (state : State m n) (valid : Valid state) :
    (potential state : Rat) = rationalPotential state := by
  have same : (potential state : Int) = integerPotential state :=
    Int.toNat_of_nonneg (le_of_lt (integer_potential_positive state valid))
  calc
    (potential state : Rat) = ((potential state : Int) : Rat) := by simp
    _ = (integerPotential state : Rat) := congrArg (fun z : Int => (z : Rat)) same
    _ = rationalPotential state := integer_potential_cast state valid

theorem potential_positive {m n : Nat} (state : State m n) (valid : Valid state) :
    0 < potential state := by
  have positive := integer_potential_positive state valid
  have same : (potential state : Int) = integerPotential state := Int.toNat_of_nonneg (le_of_lt positive)
  omega

theorem prefix_norm_positive {m n : Nat} (state : State m n) (valid : Valid state)
    (count : Nat) : 0 < prefixNorm state count := by
  exact Finset.prod_pos (fun i _ => valid.positive i)

theorem rational_potential_positive {m n : Nat} (state : State m n) (valid : Valid state) :
    0 < rationalPotential state := by
  exact Finset.prod_pos (fun i _ => prefix_norm_positive state valid (i.val + 1))

theorem descending_preserves_potential {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (count : Nat) (bound : count ≤ row.val) :
    potential (reducePrefix state row count bound) = potential state := by
  have newValid := prefix_preserves_valid state valid row count bound
  have same : rationalPotential (reducePrefix state row count bound) = rationalPotential state := by
    simp only [rationalPotential, prefixNorm, (prefix_keeps_geometry state row count bound).2]
  have castSame : (potential (reducePrefix state row count bound) : Rat) = (potential state : Rat) := by
    rw [potential_cast _ newValid, potential_cast _ valid, same]
  exact_mod_cast castSame

theorem product_pair_replacement {A : Type*} [DecidableEq A] (s : Finset A)
    (f g : A → Rat) (left right : A) (different : left ≠ right)
    (leftMem : left ∈ s) (rightMem : right ∈ s)
    (unchanged : ∀ i ∈ s, i ≠ left → i ≠ right → f i = g i)
    (pair : f left * f right = g left * g right) :
    (∏ i ∈ s, f i) = ∏ i ∈ s, g i := by
  have rightRest : right ∈ s.erase left := Finset.mem_erase.mpr ⟨different.symm, rightMem⟩
  have rest : (∏ i ∈ (s.erase left).erase right, f i) =
      ∏ i ∈ (s.erase left).erase right, g i := by
    apply Finset.prod_congr rfl
    intro i member
    obtain ⟨notRight, member⟩ := Finset.mem_erase.mp member
    obtain ⟨notLeft, member⟩ := Finset.mem_erase.mp member
    exact unchanged i member notLeft notRight
  rw [← Finset.mul_prod_erase s f leftMem, ← Finset.mul_prod_erase (s.erase left) f rightRest,
    ← Finset.mul_prod_erase s g leftMem, ← Finset.mul_prod_erase (s.erase left) g rightRest,
    ← mul_assoc, ← mul_assoc, pair, rest]

theorem swap_prefix_norm {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (adjacent : right.val = left.val + 1) (count : Nat) :
    prefixNorm (swap state left right) count = prefixNorm state count *
      (if count = right.val then combinedNorm state left right / state.norms left else 1) := by
  classical
  have different : left ≠ right := by intro same; have := congrArg Fin.val same; omega
  let s := Finset.univ.filter (fun i : Fin m => i.val < count)
  by_cases leftIn : left.val < count
  · have leftMem : left ∈ s := by simp [s, leftIn]
    by_cases rightIn : right.val < count
    · have rightMem : right ∈ s := by simp [s, rightIn]
      have notCut : count ≠ right.val := by omega
      simp only [notCut, ite_false, mul_one]
      apply product_pair_replacement s _ _ left right different leftMem rightMem
      · intro i _ notLeft notRight
        simp only [swap, notLeft, notRight, ite_false]
      · exact swap_norm_product state valid left right different
    · have cut : count = right.val := by omega
      rw [ite_eq_left cut]
      have rest : (∏ i ∈ s.erase left, (swap state left right).norms i) =
          ∏ i ∈ s.erase left, state.norms i := by
        apply Finset.prod_congr rfl
        intro i member
        obtain ⟨notLeft, member⟩ := Finset.mem_erase.mp member
        have notRight : i ≠ right := by
          intro same
          subst i
          exact rightIn (Finset.mem_filter.mp member).2
        simp only [swap, notLeft, notRight, ite_false]
      change (∏ i ∈ s, (swap state left right).norms i) =
        (∏ i ∈ s, state.norms i) * _
      rw [← Finset.mul_prod_erase s (swap state left right).norms leftMem,
        ← Finset.mul_prod_erase s state.norms leftMem, rest]
      simp only [swap, ite_true]
      field_simp [ne_of_gt (valid.positive left)]
  · have notCut : count ≠ right.val := by omega
    simp only [notCut, ite_false, mul_one]
    apply Finset.prod_congr rfl
    intro i member
    have member : i.val < count := (Finset.mem_filter.mp member).2
    have notLeft : i ≠ left := by intro same; subst i; contradiction
    have notRight : i ≠ right := by intro same; subst i; omega
    simp only [swap, notLeft, notRight, ite_false]

theorem swap_potential_ratio {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (adjacent : right.val = left.val + 1) :
    rationalPotential (swap state left right) =
      rationalPotential state * (combinedNorm state left right / state.norms left) := by
  classical
  unfold rationalPotential
  have term : ∀ i : Fin m, prefixNorm (swap state left right) (i.val + 1) =
      prefixNorm state (i.val + 1) *
        (if i = left then combinedNorm state left right / state.norms left else 1) := by
    intro i
    rw [swap_prefix_norm state valid left right adjacent]
    have same : i.val + 1 = right.val ↔ i = left := by
      constructor
      · intro equality
        exact Fin.ext (by omega)
      · intro equality
        subst i
        omega
    simp only [same]
  simp only [term, Finset.prod_mul_distrib, Finset.prod_ite_eq', Finset.mem_univ, ite_true]

theorem failed_swap_decreases_potential {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (adjacent : right.val = left.val + 1)
    (failed : state.norms right < (delta - state.mu right left * state.mu right left) * state.norms left) :
    potential (swap state left right) < potential state := by
  have ratioLess : combinedNorm state left right / state.norms left < 1 :=
    lt_trans (failed_test_combined_ratio state valid left right failed) delta_range.2
  have positive := rational_potential_positive state valid
  have less : rationalPotential (swap state left right) < rationalPotential state := by
    rw [swap_potential_ratio state valid left right adjacent]
    simpa only [mul_one] using mul_lt_mul_of_pos_left ratioLess positive
  rw [← potential_cast _ (swap_preserves_valid state valid left right adjacent),
    ← potential_cast _ valid] at less
  exact_mod_cast less

end Cryptopals.LllIntegerPotential62
