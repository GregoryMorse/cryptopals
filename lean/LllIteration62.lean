import LllStateReplay62

set_option autoImplicit false

/-! One complete source outer iteration: descending size reduction, the
delta=99/100 Lovasz branch, and its actual index transition. This proves
state/lattice preservation and bounds, not yet global termination. -/
namespace Cryptopals.LllIteration62

open LllReductionState62 LllDescendingReduction62

def delta : Rat := 99 / 100

def iteration {m n : Nat} (state : State m n) (index : Nat)
    (lower : 1 ≤ index) (upper : index < m) : State m n × Nat :=
  let row : Fin m := ⟨index, upper⟩
  let previous : Fin m := ⟨index - 1, by omega⟩
  let reduced := reducePrefix state row index le_rfl
  if reduced.norms row ≥ (delta - reduced.mu row previous * reduced.mu row previous) *
      reduced.norms previous then (reduced, index + 1)
  else (LllAdjacentSwap62.swap reduced previous row, max (index - 1) 1)

theorem delta_range : (1 : Rat) / 4 < delta ∧ delta < 1 := by norm_num [delta]

theorem iteration_preserves_valid {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    Valid (iteration state index lower upper).1 := by
  have reducedValid := prefix_preserves_valid state valid ⟨index, upper⟩ index le_rfl
  dsimp only [iteration]
  split
  · exact reducedValid
  · exact LllAdjacentSwap62.swap_preserves_valid _ reducedValid _ _ (by simp; omega)

theorem iteration_preserves_lattice {m n : Nat} (state : State m n)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    IntegerLatticeRowOperations.lattice (iteration state index lower upper).1.basis =
      IntegerLatticeRowOperations.lattice state.basis := by
  have reducedLattice := prefix_preserves_lattice state ⟨index, upper⟩ index le_rfl
  dsimp only [iteration]
  split
  · exact reducedLattice
  · exact (LllAdjacentSwap62.swap_preserves_lattice _ _ _).trans reducedLattice

theorem iteration_index_bounds {m n : Nat} (state : State m n)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    1 ≤ (iteration state index lower upper).2 ∧ (iteration state index lower upper).2 ≤ m := by
  dsimp only [iteration]
  split <;> simp only <;> omega

theorem iteration_preserves_independence {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    LinearIndependent Rat (fun row => rationalize ((iteration state index lower upper).1.basis row)) := by
  exact rational_basis_independent _ (iteration_preserves_valid state valid index lower upper)

theorem failed_test_combined_ratio {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m)
    (failed : state.norms right < (delta - state.mu right left * state.mu right left) * state.norms left) :
    LllAdjacentSwap62.combinedNorm state left right / state.norms left < delta := by
  apply (div_lt_iff₀ (valid.positive left)).mpr
  unfold LllAdjacentSwap62.combinedNorm
  nlinarith

end Cryptopals.LllIteration62
