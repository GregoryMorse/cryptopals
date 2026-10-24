import LllRationalDenominators62
import LllExecutionBounds62

set_option autoImplicit false

/-! Input-height numerator/denominator bounds at every reached source
frontier and in every initialization projection prefix. No representation
bound is supplied as an assumption to the execution theorems. -/
namespace Cryptopals.LllExecutionRationals62

open LllGramSchmidtUpdates62 LllReductionState62 LllNormBounds62 LllRowBounds62
open LllPartialReduction62 LllMagnitudeBits62 LllExecutionBounds62 LllStateInitialization62
open LllRationalDenominators62 LllOrthogonalResidual62

theorem frontier_valid_and_norm_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val) (steps : Nat) :
    Valid (takeReductions state row row.val le_rfl steps) ∧
      NormBound (takeReductions state row row.val le_rfl steps) (inputBound n height) := by
  have facts := input_reached_invariants basis independent height entries state row.val reached
  refine ⟨take_preserves_valid state facts.1 row row.val le_rfl steps, ?_⟩
  intro i
  rw [(take_keeps_geometry state row row.val le_rfl steps).2]
  exact facts.2.1 i

theorem input_frontier_coefficient_representation {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (stepBound : steps ≤ row.val) (i j : Fin m) (before : j < i) :
    let value := (takeReductions state row row.val le_rfl steps).mu i j
    (value.den : Int) ≤ (2 : Int) ^ (normBits n height * m) ∧
      |value.num| ≤ (2 : Int) ^ (m + coefficientBits m (normBits n height) + normBits n height * m) := by
  have facts := frontier_valid_and_norm_bound basis independent height entries state row reached steps
  exact coefficient_representation_binary _ facts.1 i j before _ _ _
    (input_bound_one_le n height) (input_bound_binary n height) facts.2
    (input_frontier_coefficient_values basis independent height entries state row reached steps stepBound i j before)

theorem input_frontier_norm_representation {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (i : Fin m) :
    let value := (takeReductions state row row.val le_rfl steps).norms i
    (value.den : Int) ≤ (2 : Int) ^ (normBits n height * m) ∧
      |value.num| ≤ (2 : Int) ^ (normBits n height + normBits n height * m) := by
  have facts := frontier_valid_and_norm_bound basis independent height entries state row reached steps
  exact norm_representation_binary _ facts.1 i _ _
    (input_bound_one_le n height) (input_bound_binary n height) facts.2

theorem input_frontier_orthogonal_representation {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (i : Fin m) (column : Fin n) :
    let value := (takeReductions state row row.val le_rfl steps).orthogonal i column
    (value.den : Int) ≤ (2 : Int) ^ (normBits n height * m) ∧
      |value.num| ≤ (2 : Int) ^ (normBits n height + 1 + normBits n height * m) := by
  have facts := frontier_valid_and_norm_bound basis independent height entries state row reached steps
  exact orthogonal_representation_binary _ facts.1 i column _ _
    (input_bound_one_le n height) (input_bound_binary n height) facts.2

theorem input_initialization_projection_representation {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (countBound : count ≤ m) (row : Fin m) (column : Fin n) :
    let value := LllProjectionLoop62.projectLoop (rationalize (basis row))
      (prefixOrthogonal (initialState basis) count countBound) (rationalize (basis row)) column
    (value.den : Int) ≤ (2 : Int) ^ (normBits n height * count) ∧
      |value.num| ≤ (2 : Int) ^ (normBits n height + 1 + normBits n height * count) := by
  dsimp only
  rw [source_projection_is_residual]
  exact initialization_residual_representation _ (initialized_valid basis independent)
    countBound (basis row) column _ _ (input_bound_one_le n height) (input_bound_binary n height)
    (input_initial_norms basis independent height entries) (input_row_bound basis height entries row)

theorem input_reached_coefficient_representation {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (index : Nat) (reached : Reached (initialState basis) 1 state index)
    (i j : Fin m) (before : j < i) :
    ((state.mu i j).den : Int) ≤ (2 : Int) ^ (normBits n height * m) ∧
      |(state.mu i j).num| ≤ (2 : Int) ^ (coefficientBits m (normBits n height) + normBits n height * m) := by
  have facts := input_reached_invariants basis independent height entries state index reached
  have valueBound := le_trans (used_coefficient_bound state facts.1 _ (input_bound_one_le n height)
    facts.2.1 facts.2.2.1 i j before)
    (coefficient_bound_binary m (normBits n height) _ (input_bound_one_le n height) (input_bound_binary n height))
  exact coefficient_representation_binary state facts.1 i j before _ _ _
    (input_bound_one_le n height) (input_bound_binary n height) facts.2.1 valueBound

theorem initialization_prefix_source_data {m n count : Nat} (basis : Fin m → Fin n → Int)
    (countBound : count ≤ m) :
    prefixOrthogonal (initialState basis) count countBound = (sourceData basis).orthogonal.take count := by
  apply List.ext_getElem
  · simp only [prefixOrthogonal, List.length_ofFn, List.length_take, source_orthogonal_length,
      Nat.min_eq_left countBound]
  · intro index hi _
    have smaller : index < count := by simpa only [prefixOrthogonal, List.length_ofFn] using hi
    have actual : index < (sourceData basis).orthogonal.length := by rw [source_orthogonal_length]; omega
    simp only [prefixOrthogonal, List.getElem_ofFn, initialState, List.getElem_take,
      Fin.val_castLE, getElem!_pos, actual]

theorem input_initialization_table_projection_representation {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (countBound : count ≤ m) (row : Fin m) (column : Fin n) :
    let value := LllProjectionLoop62.projectLoop (rationalize (basis row))
      ((sourceData basis).orthogonal.take count) (rationalize (basis row)) column
    (value.den : Int) ≤ (2 : Int) ^ (normBits n height * count) ∧
      |value.num| ≤ (2 : Int) ^ (normBits n height + 1 + normBits n height * count) := by
  have bounded := input_initialization_projection_representation basis independent height entries countBound row column
  rw [initialization_prefix_source_data basis countBound] at bounded
  exact bounded

end Cryptopals.LllExecutionRationals62
