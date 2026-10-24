import LllSizeReduction62

set_option autoImplicit false

/-! The complete descending previous-row loop. It visits every previous
index once, preserves the global state/lattice and establishes all required
half-size coefficient inequalities without disturbing completed columns. -/
namespace Cryptopals.LllDescendingReduction62

open LllReductionState62 LllSizeReduction62

def reducePrefix {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) : State m n :=
  match count with
  | 0 => state
  | previous + 1 =>
    let index : Fin m := ⟨previous, by omega⟩
    reducePrefix (reduceNearest state row index) row previous (by omega)
termination_by structural count

theorem prefix_preserves_valid {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (count : Nat) (bound : count ≤ row.val) :
    Valid (reducePrefix state row count bound) := by
  induction count generalizing state with
  | zero => exact valid
  | succ previous ih =>
    let index : Fin m := ⟨previous, by omega⟩
    change Valid (reducePrefix (reduceNearest state row index) row previous (by omega))
    apply ih
    exact nearest_preserves_valid state valid row index (by change previous < row.val; omega)

theorem prefix_preserves_lattice {m n : Nat} (state : State m n)
    (row : Fin m) (count : Nat) (bound : count ≤ row.val) :
    IntegerLatticeRowOperations.lattice (reducePrefix state row count bound).basis =
      IntegerLatticeRowOperations.lattice state.basis := by
  induction count generalizing state with
  | zero => rfl
  | succ previous ih =>
    let index : Fin m := ⟨previous, by omega⟩
    change IntegerLatticeRowOperations.lattice
      (reducePrefix (reduceNearest state row index) row previous (by omega)).basis = _
    rw [ih]
    exact reduction_preserves_lattice state row index _ (by change previous < row.val; omega)

theorem prefix_keeps_geometry {m n : Nat} (state : State m n)
    (row : Fin m) (count : Nat) (bound : count ≤ row.val) :
    (reducePrefix state row count bound).orthogonal = state.orthogonal ∧
      (reducePrefix state row count bound).norms = state.norms := by
  induction count generalizing state with
  | zero => exact ⟨rfl, rfl⟩
  | succ previous ih =>
    let index : Fin m := ⟨previous, by omega⟩
    change (reducePrefix (reduceNearest state row index) row previous (by omega)).orthogonal = _ ∧
      (reducePrefix (reduceNearest state row index) row previous (by omega)).norms = _
    exact ih (reduceNearest state row index) (by omega)

theorem prefix_other_row {m n : Nat} (state : State m n)
    (row other : Fin m) (different : other ≠ row) (count : Nat) (bound : count ≤ row.val) :
    (reducePrefix state row count bound).basis other = state.basis other ∧
      (reducePrefix state row count bound).mu other = state.mu other := by
  induction count generalizing state with
  | zero => exact ⟨rfl, rfl⟩
  | succ previous ih =>
    let index : Fin m := ⟨previous, by omega⟩
    change (reducePrefix (reduceNearest state row index) row previous (by omega)).basis other = _ ∧
      (reducePrefix (reduceNearest state row index) row previous (by omega)).mu other = _
    obtain ⟨basisEq, muEq⟩ := ih (reduceNearest state row index) (by omega)
    refine ⟨basisEq.trans ?_, muEq.trans ?_⟩
    · exact IntegerLatticeRowOperations.reduce_row_other _ _ _ _ _ different
    · funext column
      exact reduced_mu_other_row _ _ _ _ _ _ different

theorem prefix_keeps_later_coefficient {m n : Nat} (state : State m n)
    (row column : Fin m) (count : Nat) (bound : count ≤ row.val)
    (later : count ≤ column.val) :
    (reducePrefix state row count bound).mu row column = state.mu row column := by
  induction count generalizing state with
  | zero => rfl
  | succ previous ih =>
    let index : Fin m := ⟨previous, by omega⟩
    change (reducePrefix (reduceNearest state row index) row previous (by omega)).mu row column = _
    rw [ih _ (by omega) (by omega)]
    exact reduced_mu_later _ _ _ _ _ (by change previous < column.val; omega)

theorem prefix_reduces_coefficients {m n : Nat} (state : State m n)
    (row : Fin m) (count : Nat) (bound : count ≤ row.val) :
    ∀ column : Fin m, column.val < count →
      |(reducePrefix state row count bound).mu row column| ≤ (1 : Rat) / 2 := by
  induction count generalizing state with
  | zero => intro column smaller; omega
  | succ previous ih =>
    let index : Fin m := ⟨previous, by omega⟩
    intro column smaller
    change |(reducePrefix (reduceNearest state row index) row previous (by omega)).mu row column| ≤ _
    by_cases earlier : column.val < previous
    · exact ih (reduceNearest state row index) (by omega) column earlier
    · have same : column = index := by
        apply Fin.ext
        change column.val = previous
        omega
      subst column
      rw [prefix_keeps_later_coefficient _ _ _ _ _ (by rfl)]
      exact nearest_pivot_size state row index

theorem complete_size_reduction {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) :
    Valid (reducePrefix state row row.val le_rfl) ∧
      ∀ column : Fin m, column < row →
        |(reducePrefix state row row.val le_rfl).mu row column| ≤ (1 : Rat) / 2 := by
  exact ⟨prefix_preserves_valid state valid row row.val le_rfl,
    prefix_reduces_coefficients state row row.val le_rfl⟩

end Cryptopals.LllDescendingReduction62
