import LllIteration62

set_option autoImplicit false

/-! The processed-prefix invariant of the actual source controller.
Passing Lovasz extends the prefix; an adjacent swap permits precisely the
source retreat max(index-1,1). Termination remains a separate obligation. -/
namespace Cryptopals.LllReducedPrefix62

open LllReductionState62 LllDescendingReduction62

def previous {m : Nat} (row : Fin m) : Fin m :=
  ⟨row.val - 1, lt_of_le_of_lt (Nat.sub_le _ _) row.isLt⟩

def passes {m n : Nat} (state : State m n) (row : Fin m) : Prop :=
  state.norms row ≥
    (LllIteration62.delta - state.mu row (previous row) * state.mu row (previous row)) *
      state.norms (previous row)

structure ReducedBefore {m n : Nat} (state : State m n) (limit : Nat) : Prop where
  size : ∀ row : Fin m, row.val < limit → ∀ column : Fin m, column < row →
    |state.mu row column| ≤ (1 : Rat) / 2
  lovasz : ∀ row : Fin m, 0 < row.val → row.val < limit → passes state row

def IsReduced {m n : Nat} (state : State m n) : Prop :=
  (∀ row column : Fin m, column < row → |state.mu row column| ≤ (1 : Rat) / 2) ∧
    ∀ row : Fin m, 0 < row.val → passes state row

theorem initial_prefix {m n : Nat} (state : State m n) : ReducedBefore state 1 := by
  constructor
  · intro row bound column earlier
    omega
  · intro row positive bound
    omega

theorem descending_keeps_prefix {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) (limit : Nat) (earlier : limit ≤ row.val)
    (old : ReducedBefore state limit) : ReducedBefore (reducePrefix state row count bound) limit := by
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
    (old : ReducedBefore state row.val)
    (passed : passes (reducePrefix state row row.val le_rfl) row) :
    ReducedBefore (reducePrefix state row row.val le_rfl) (row.val + 1) := by
  have preserved := descending_keeps_prefix state row row.val le_rfl row.val le_rfl old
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

theorem swap_keeps_earlier_fields {m n : Nat} (state : State m n) (left right row : Fin m)
    (adjacent : right.val = left.val + 1) (earlier : row < left) :
    (LllAdjacentSwap62.swap state left right).mu row = state.mu row ∧
      (LllAdjacentSwap62.swap state left right).norms row = state.norms row := by
  have before : left < right := by omega
  have notLeft : row ≠ left := ne_of_lt earlier
  have notRight : row ≠ right := ne_of_lt (lt_trans earlier before)
  have notLater : ¬right < row := not_lt_of_gt (lt_trans earlier before)
  constructor
  · funext column
    simp only [LllAdjacentSwap62.swap, LllSwapReconstruction62.swapMu,
      notLeft, notRight, notLater, ite_false]
  · simp only [LllAdjacentSwap62.swap, notLeft, notRight, ite_false]

theorem swap_retreats_prefix {m n : Nat} (state : State m n) (left right : Fin m)
    (adjacent : right.val = left.val + 1) (old : ReducedBefore state right.val) :
    ReducedBefore (LllAdjacentSwap62.swap state left right) (max left.val 1) := by
  by_cases zero : left.val = 0
  · simpa only [zero, Nat.zero_max] using initial_prefix (LllAdjacentSwap62.swap state left right)
  · have maxEq : max left.val 1 = left.val := max_eq_left (by omega)
    rw [maxEq]
    constructor
    · intro row member column before
      have earlier : row < left := member
      rw [(swap_keeps_earlier_fields state left right row adjacent earlier).1]
      exact old.size row (by omega) column before
    · intro row positive member
      have earlier : row < left := member
      have previousEarlier : previous row < left := by
        change row.val - 1 < left.val
        omega
      unfold passes
      rw [(swap_keeps_earlier_fields state left right row adjacent earlier).1,
        (swap_keeps_earlier_fields state left right row adjacent earlier).2,
        (swap_keeps_earlier_fields state left right (previous row) adjacent previousEarlier).2]
      exact old.lovasz row positive (by omega)

theorem iteration_preserves_prefix {m n : Nat} (state : State m n)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) (old : ReducedBefore state index) :
    ReducedBefore (LllIteration62.iteration state index lower upper).1
      (LllIteration62.iteration state index lower upper).2 := by
  dsimp only [LllIteration62.iteration]
  split
  · rename_i passed
    exact passing_extends_prefix state ⟨index, upper⟩ old passed
  · have preserved := descending_keeps_prefix state ⟨index, upper⟩ index le_rfl index le_rfl old
    exact swap_retreats_prefix _ ⟨index - 1, by omega⟩ ⟨index, upper⟩ (by simp; omega) preserved

theorem exit_is_reduced {m n : Nat} (state : State m n) (processed : ReducedBefore state m) :
    IsReduced state := by
  exact ⟨fun row column earlier => processed.size row row.isLt column earlier,
    fun row positive => processed.lovasz row positive row.isLt⟩

end Cryptopals.LllReducedPrefix62
