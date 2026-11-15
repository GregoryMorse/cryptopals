import LllReducedPrefix62

set_option autoImplicit false

/-! The exact descending-size-reduction and Lovasz controller for every
rational delta strictly between one quarter and one. -/
namespace Cryptopals.LllParameterControl62

open LllReductionState62 LllDescendingReduction62
open LllReducedPrefix62 (previous)

structure Parameter where
  value : Rat
  lower : (1 : Rat) / 4 < value
  upper : value < 1

def defaultParameter : Parameter :=
  ⟨99 / 100, by norm_num, by norm_num⟩

variable (parameter : Parameter)

def iteration {m n : Nat} (state : State m n) (index : Nat)
    (lower : 1 ≤ index) (upper : index < m) : State m n × Nat :=
  let row : Fin m := ⟨index, upper⟩
  let previous : Fin m := ⟨index - 1, by omega⟩
  let reduced := reducePrefix state row index le_rfl
  if reduced.norms row ≥ (parameter.value - reduced.mu row previous * reduced.mu row previous) *
      reduced.norms previous then (reduced, index + 1)
  else (LllAdjacentSwap62.swap reduced previous row, max (index - 1) 1)

theorem iteration_preserves_valid {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    Valid (iteration parameter state index lower upper).1 := by
  have reducedValid := prefix_preserves_valid state valid ⟨index, upper⟩ index le_rfl
  dsimp only [iteration]
  split
  · exact reducedValid
  · exact LllAdjacentSwap62.swap_preserves_valid _ reducedValid _ _ (by simp; omega)

theorem iteration_preserves_lattice {m n : Nat} (state : State m n)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    IntegerLatticeRowOperations.lattice (iteration parameter state index lower upper).1.basis =
      IntegerLatticeRowOperations.lattice state.basis := by
  have reducedLattice := prefix_preserves_lattice state ⟨index, upper⟩ index le_rfl
  dsimp only [iteration]
  split
  · exact reducedLattice
  · exact (LllAdjacentSwap62.swap_preserves_lattice _ _ _).trans reducedLattice

theorem iteration_index_bounds {m n : Nat} (state : State m n)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    1 ≤ (iteration parameter state index lower upper).2 ∧ (iteration parameter state index lower upper).2 ≤ m := by
  dsimp only [iteration]
  split <;> simp only <;> omega

theorem iteration_preserves_independence {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    LinearIndependent Rat (fun row => rationalize ((iteration parameter state index lower upper).1.basis row)) := by
  exact rational_basis_independent _ (iteration_preserves_valid parameter state valid index lower upper)

theorem failed_test_combined_ratio {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m)
    (failed : state.norms right < (parameter.value - state.mu right left * state.mu right left) * state.norms left) :
    LllAdjacentSwap62.combinedNorm state left right / state.norms left < parameter.value := by
  apply (div_lt_iff₀ (valid.positive left)).mpr
  unfold LllAdjacentSwap62.combinedNorm
  nlinarith

def passes {m n : Nat} (state : State m n) (row : Fin m) : Prop :=
  state.norms row ≥
    (parameter.value - state.mu row (previous row) * state.mu row (previous row)) *
      state.norms (previous row)

structure ReducedBefore {m n : Nat} (state : State m n) (limit : Nat) : Prop where
  size : ∀ row : Fin m, row.val < limit → ∀ column : Fin m, column < row →
    |state.mu row column| ≤ (1 : Rat) / 2
  lovasz : ∀ row : Fin m, 0 < row.val → row.val < limit → passes parameter state row

def IsReduced {m n : Nat} (state : State m n) : Prop :=
  (∀ row column : Fin m, column < row → |state.mu row column| ≤ (1 : Rat) / 2) ∧
    ∀ row : Fin m, 0 < row.val → passes parameter state row

theorem initial_prefix {m n : Nat} (state : State m n) : ReducedBefore parameter state 1 := by
  constructor
  · intro row bound column earlier
    omega
  · intro row positive bound
    omega

theorem descending_keeps_prefix {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) (limit : Nat) (earlier : limit ≤ row.val)
    (old : ReducedBefore parameter state limit) : ReducedBefore parameter (reducePrefix state row count bound) limit := by
  have geometry := prefix_keeps_geometry state row count bound
  constructor
  · intro i member column before
    have different : i ≠ row := by intro same; subst i; omega
    rw [(prefix_other_row state row i different count bound).2]
    exact old.size i member column before
  · intro i positive member
    have different : i ≠ row := by intro same; subst i; omega
    unfold passes
    rw [geometry.2, (prefix_other_row state row i different count bound).2]
    exact old.lovasz i positive member

theorem passing_extends_prefix {m n : Nat} (state : State m n) (row : Fin m)
    (old : ReducedBefore parameter state row.val)
    (passed : passes parameter (reducePrefix state row row.val le_rfl) row) :
    ReducedBefore parameter (reducePrefix state row row.val le_rfl) (row.val + 1) := by
  have preserved := descending_keeps_prefix parameter state row row.val le_rfl row.val le_rfl old
  constructor
  · intro i member column before
    by_cases earlier : i.val < row.val
    · exact preserved.size i earlier column before
    · have same : i = row := Fin.ext (by omega)
      subst i
      exact prefix_reduces_coefficients state row row.val le_rfl column before
  · intro i positive member
    by_cases earlier : i.val < row.val
    · exact preserved.lovasz i positive earlier
    · have same : i = row := Fin.ext (by omega)
      subst i
      exact passed

theorem swap_retreats_prefix {m n : Nat} (state : State m n) (left right : Fin m)
    (adjacent : right.val = left.val + 1) (old : ReducedBefore parameter state right.val) :
    ReducedBefore parameter (LllAdjacentSwap62.swap state left right) (max left.val 1) := by
  by_cases zero : left.val = 0
  · simpa only [zero, Nat.zero_max] using initial_prefix parameter (LllAdjacentSwap62.swap state left right)
  · have maxEq : max left.val 1 = left.val := max_eq_left (by omega)
    rw [maxEq]
    constructor
    · intro row member column before
      have earlier : row < left := member
      rw [(LllReducedPrefix62.swap_keeps_earlier_fields state left right row adjacent earlier).1]
      exact old.size row (by omega) column before
    · intro row positive member
      have earlier : row < left := member
      have previousEarlier : previous row < left := by
        change row.val - 1 < left.val
        omega
      unfold passes
      rw [(LllReducedPrefix62.swap_keeps_earlier_fields state left right row adjacent earlier).1,
        (LllReducedPrefix62.swap_keeps_earlier_fields state left right row adjacent earlier).2,
        (LllReducedPrefix62.swap_keeps_earlier_fields state left right (previous row) adjacent previousEarlier).2]
      exact old.lovasz row positive (by omega)

theorem iteration_preserves_prefix {m n : Nat} (state : State m n)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) (old : ReducedBefore parameter state index) :
    ReducedBefore parameter (iteration parameter state index lower upper).1
      (iteration parameter state index lower upper).2 := by
  dsimp only [iteration]
  split
  · rename_i passed
    exact passing_extends_prefix parameter state ⟨index, upper⟩ old passed
  · have preserved := descending_keeps_prefix parameter state ⟨index, upper⟩ index le_rfl index le_rfl old
    exact swap_retreats_prefix parameter _ ⟨index - 1, by omega⟩ ⟨index, upper⟩ (by simp; omega) preserved

theorem exit_is_reduced {m n : Nat} (state : State m n) (processed : ReducedBefore parameter state m) :
    IsReduced parameter state := by
  exact ⟨fun row column earlier => processed.size row row.isLt column earlier,
    fun row positive => processed.lovasz row positive row.isLt⟩

theorem default_iteration {m n : Nat} (state : State m n) (index : Nat)
    (lower : 1 ≤ index) (upper : index < m) :
    iteration defaultParameter state index lower upper =
      LllIteration62.iteration state index lower upper := rfl

end Cryptopals.LllParameterControl62
