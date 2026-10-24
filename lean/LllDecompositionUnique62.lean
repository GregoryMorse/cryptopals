import LllAdjugateProjection62
import LllCompleteReduction62

set_option autoImplicit false

/-! Uniqueness concerns only orthogonal witnesses, norms and used mu
cells. Unused source coefficient cells need not agree or be normalized. -/
namespace Cryptopals.LllDecompositionUnique62

open LllGramSchmidtUpdates62 LllReductionState62 LllAdjugateProjection62
open LllOrthogonalResidual62 LllReducedPrefix62 LllStateInitialization62
open LllCompleteReduction62

theorem orthogonal_unique {m n : Nat} (first second : State m n)
    (firstValid : Valid first) (secondValid : Valid second) (sameBasis : first.basis = second.basis)
    (row : Fin m) : first.orthogonal row = second.orthogonal row := by
  rw [orthogonal_row_is_residual first firstValid row,
    ← projection_is_residual first firstValid (Nat.le_of_lt row.isLt),
    orthogonal_row_is_residual second secondValid row,
    ← projection_is_residual second secondValid (Nat.le_of_lt row.isLt), sameBasis]

theorem norms_unique {m n : Nat} (first second : State m n)
    (firstValid : Valid first) (secondValid : Valid second) (sameBasis : first.basis = second.basis)
    (row : Fin m) : first.norms row = second.norms row := by
  rw [firstValid.norm_eq, secondValid.norm_eq,
    orthogonal_unique first second firstValid secondValid sameBasis row]

theorem used_coefficients_unique {m n : Nat} (first second : State m n)
    (firstValid : Valid first) (secondValid : Valid second) (sameBasis : first.basis = second.basis)
    (row column : Fin m) (before : column < row) : first.mu row column = second.mu row column := by
  rw [← used_coefficient_correct first firstValid row column before,
    ← used_coefficient_correct second secondValid row column before, sameBasis,
    orthogonal_unique first second firstValid secondValid sameBasis column]

theorem fresh_tables_agree {m n : Nat} (state : State m n) (valid : Valid state) :
    state.orthogonal = (initialState state.basis).orthogonal ∧
      state.norms = (initialState state.basis).norms ∧
      ∀ row column, column < row → state.mu row column = (initialState state.basis).mu row column := by
  have freshValid := initialized_valid state.basis (rational_basis_independent state valid)
  refine ⟨?_, ?_, ?_⟩
  · funext row
    exact orthogonal_unique state _ valid freshValid rfl row
  · funext row
    exact norms_unique state _ valid freshValid rfl row
  · exact used_coefficients_unique state _ valid freshValid rfl

theorem reducedness_transfer {m n : Nat} (first second : State m n)
    (firstValid : Valid first) (secondValid : Valid second) (sameBasis : first.basis = second.basis) :
    IsReduced first ↔ IsReduced second := by
  have passSame (row : Fin m) (positive : 0 < row.val) : passes first row ↔ passes second row := by
    have earlier : previous row < row := by change row.val - 1 < row.val; omega
    unfold passes
    rw [norms_unique first second firstValid secondValid sameBasis row,
      norms_unique first second firstValid secondValid sameBasis (previous row),
      used_coefficients_unique first second firstValid secondValid sameBasis row (previous row) earlier]
  constructor
  · intro reduced
    constructor
    · intro row column before
      rw [← used_coefficients_unique first second firstValid secondValid sameBasis row column before]
      exact reduced.1 row column before
    · intro row positive
      exact (passSame row positive).mp (reduced.2 row positive)
  · intro reduced
    constructor
    · intro row column before
      rw [used_coefficients_unique first second firstValid secondValid sameBasis row column before]
      exact reduced.1 row column before
    · intro row positive
      exact (passSame row positive).mpr (reduced.2 row positive)

theorem fresh_reducedness_iff {m n : Nat} (state : State m n) (valid : Valid state) :
    IsReduced state ↔ IsReduced (initialState state.basis) := by
  exact reducedness_transfer state _ valid
    (initialized_valid state.basis (rational_basis_independent state valid)) rfl

theorem fresh_initialization_guard_returns {m n : Nat} (state : State m n) (valid : Valid state)
    (nonempty : 0 < m) :
    LllGramSchmidtGuard62.checkedRun (sourceRows state.basis) = some (sourceData state.basis) := by
  exact initialization_guard_returns state.basis nonempty (rational_basis_independent state valid)

theorem total_output_fresh_reduced {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    IsReduced (initialState (reduceIndependent basis independent).state.basis) := by
  exact (fresh_reducedness_iff _ (reduction_correct basis independent).1).mp
    (reduction_returns_reduced basis independent)

end Cryptopals.LllDecompositionUnique62
