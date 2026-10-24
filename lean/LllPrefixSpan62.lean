import LllFinitePrefixSums62
import Mathlib.Tactic.Abel

set_option autoImplicit false

/-! Equality of integer-row and orthogonal-row rational prefix spans for
every globally valid state. No precomputed projection data are supplied. -/
namespace Cryptopals.LllPrefixSpan62

open LllGramSchmidtUpdates62 LllReductionState62 LllFinitePrefixSums62
open scoped BigOperators Matrix

def prefixSpan {m n : Nat} (vectors : Fin m → Vector n) (count : Nat) : Submodule Rat (Vector n) :=
  Submodule.span Rat {v | ∃ i, i.val < count ∧ vectors i = v}

def perpendicular {n : Nat} (vector : Vector n) : Submodule Rat (Vector n) where
  carrier := {v | vector ⬝ᵥ v = 0}
  zero_mem' := by simp
  add_mem' := by
    intro a b ha hb
    change vector ⬝ᵥ a = 0 at ha
    change vector ⬝ᵥ b = 0 at hb
    change vector ⬝ᵥ (a + b) = 0
    rw [dotProduct_add, ha, hb, add_zero]
  smul_mem' := by
    intro c a ha
    change vector ⬝ᵥ a = 0 at ha
    change vector ⬝ᵥ (c • a) = 0
    rw [dotProduct_smul, ha, smul_zero]

theorem prefix_member {m n : Nat} (vectors : Fin m → Vector n) (count : Nat)
    (row : Fin m) (before : row.val < count) : vectors row ∈ prefixSpan vectors count := by
  exact Submodule.subset_span ⟨row, before, rfl⟩

theorem prefix_mono {m n : Nat} (vectors : Fin m → Vector n) (first second : Nat) (bound : first ≤ second) :
    prefixSpan vectors first ≤ prefixSpan vectors second := by
  apply Submodule.span_mono
  intro v ⟨row, before, equality⟩
  exact ⟨row, lt_of_lt_of_le before bound, equality⟩

theorem combination_mem_prefix {m n : Nat} (vectors : Fin m → Vector n) (weights : Fin m → Rat)
    (count : Nat) (outside : ∀ i, count ≤ i.val → weights i = 0) :
    combination weights vectors ∈ prefixSpan vectors count := by
  apply Submodule.sum_mem
  intro i _
  by_cases before : i.val < count
  · exact Submodule.smul_mem _ _ (prefix_member vectors count i before)
  · rw [outside i (by omega), zero_smul]
    exact Submodule.zero_mem _

theorem basis_mem_orthogonal_prefix {m n : Nat} (state : State m n) (valid : Valid state)
    (count : Nat) (row : Fin m) (before : row.val < count) :
    rationalize (state.basis row) ∈ prefixSpan state.orthogonal count := by
  rw [valid.reconstruction row]
  apply combination_mem_prefix
  intro i outside
  exact triangular_above _ _ _ (by change row.val < i.val; omega)

theorem orthogonal_mem_basis_prefix {m n : Nat} (state : State m n) (valid : Valid state)
    (count : Nat) : ∀ row : Fin m, row.val < count →
      state.orthogonal row ∈ prefixSpan (fun i => rationalize (state.basis i)) count := by
  induction count with
  | zero => intro row before; omega
  | succ count ih =>
    intro row before
    by_cases old : row.val < count
    · exact prefix_mono _ count (count + 1) (Nat.le_succ _) (ih row old)
    · have same : row.val = count := by omega
      have reconstruction := valid.reconstruction row
      rw [triangular_combination, take_sum_ofFn _ _ (Nat.le_of_lt row.isLt)] at reconstruction
      have previous : (∑ i : Fin m, if i.val < row.val then state.mu row i • state.orthogonal i else 0) ∈
          prefixSpan (fun i => rationalize (state.basis i)) (count + 1) := by
        apply Submodule.sum_mem
        intro i _
        split
        · rename_i earlier
          apply Submodule.smul_mem
          exact prefix_mono _ count (count + 1) (Nat.le_succ _) (ih i (by omega))
        · exact Submodule.zero_mem _
      have result := (prefixSpan (fun i => rationalize (state.basis i)) (count + 1)).sub_mem
        (prefix_member _ _ row before) previous
      rw [reconstruction, add_sub_cancel_right] at result
      exact result

theorem prefix_spans_equal {m n : Nat} (state : State m n) (valid : Valid state) (count : Nat) :
    prefixSpan (fun i => rationalize (state.basis i)) count = prefixSpan state.orthogonal count := by
  apply le_antisymm
  · apply Submodule.span_le.mpr
    intro v ⟨row, before, equality⟩
    rw [← equality]
    exact basis_mem_orthogonal_prefix state valid count row before
  · apply Submodule.span_le.mpr
    intro v ⟨row, before, equality⟩
    rw [← equality]
    exact orthogonal_mem_basis_prefix state valid count row before

theorem dot_zero_on_prefix_span {m n : Nat} (vector : Vector n) (vectors : Fin m → Vector n)
    (count : Nat) (orthogonal : ∀ i, i.val < count → vector ⬝ᵥ vectors i = 0)
    (value : Vector n) (member : value ∈ prefixSpan vectors count) : vector ⬝ᵥ value = 0 := by
  have contained : prefixSpan vectors count ≤ perpendicular vector := by
    apply Submodule.span_le.mpr
    intro v ⟨row, before, equality⟩
    rw [← equality]
    exact orthogonal row before
  exact contained member

theorem projection_unique {m n : Nat} (vectors : Fin m → Vector n) (count : Nat)
    (original first second : Vector n)
    (firstDifference : original - first ∈ prefixSpan vectors count)
    (secondDifference : original - second ∈ prefixSpan vectors count)
    (firstOrthogonal : ∀ i, i.val < count → first ⬝ᵥ vectors i = 0)
    (secondOrthogonal : ∀ i, i.val < count → second ⬝ᵥ vectors i = 0) : first = second := by
  have difference : first - second ∈ prefixSpan vectors count := by
    have member := (prefixSpan vectors count).sub_mem secondDifference firstDifference
    convert member using 1
    abel
  have orthogonal : ∀ i, i.val < count → (first - second) ⬝ᵥ vectors i = 0 := by
    intro i before
    rw [sub_dotProduct, firstOrthogonal i before, secondOrthogonal i before, sub_zero]
  have normZero := dot_zero_on_prefix_span (first - second) vectors count orthogonal _ difference
  exact sub_eq_zero.mp (dotProduct_self_eq_zero.mp normZero)

end Cryptopals.LllPrefixSpan62
