import LllParameterQuantitative62
import LllIntegerCoordinates62
import LllIndependentCompetitors62
import LllSuccessiveMinima62
import LllDeterminantQuality62
import LllVolumePreservation62
import LllEuclideanMinima62

set_option autoImplicit false

/-! Full-interval LLL approximation, successive minima and volume bounds.
Squared norms retain the paper's exact parameter-sensitive constants. -/
namespace Cryptopals.LllParameterQuality62

open LllReductionState62 LllGramSchmidtUpdates62 LllGramDeterminant62
open LllIntegerCoordinates62 LllSuccessiveMinima62 IntegerLatticeRowOperations
open LllParameterControl62 LllParameterTermination62
open LllQualityRows62 (basis_norm_prefix first_row_norm)
open LllIndependentCompetitors62 (independent_has_tail)
open LllVolumePreservation62 (volumeSquared descending_volume swap_volume)
open LllStateInitialization62
open LllReducedPrefix62 (previous)
open LllDescendingReduction62 (prefix_preserves_valid)
open scoped BigOperators

def rho (parameter : Parameter) : Rat := parameter.value - 1 / 4

def alpha (parameter : Parameter) : Rat := 1 / rho parameter

variable (parameter : Parameter)

theorem constants : 0 < rho parameter ∧ rho parameter < 1 ∧ 1 < alpha parameter ∧
    rho parameter * alpha parameter = 1 ∧ parameter.value - (1 : Rat) / 4 = rho parameter ∧
    1 + alpha parameter / 4 ≤ alpha parameter := by
  have rhoPositive : 0 < rho parameter := sub_pos.mpr parameter.lower
  have rhoBelow : rho parameter < 1 := by dsimp [rho]; have := parameter.upper; linarith
  have alphaPositive : 0 < alpha parameter := one_div_pos.mpr rhoPositive
  have alphaAbove : 1 < alpha parameter := (lt_div_iff₀ rhoPositive).mpr (by simpa using rhoBelow)
  have product : rho parameter * alpha parameter = 1 := mul_one_div_cancel (ne_of_gt rhoPositive)
  have scaled := mul_lt_mul_of_pos_right parameter.upper alphaPositive
  have margin : 1 + alpha parameter / 4 ≤ alpha parameter := by
    dsimp [rho] at product
    nlinarith
  exact ⟨rhoPositive, rhoBelow, alphaAbove, product, rfl, margin⟩

theorem alpha_nonnegative : 0 ≤ alpha parameter :=
  le_of_lt (lt_trans (by norm_num : (0 : Rat) < 1) (constants parameter).2.2.1)

theorem adjacent_lower {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (row : Fin m) (positive : 0 < row.val) : rho parameter * state.norms (previous row) ≤ state.norms row := by
  have before : previous row < row := by change row.val - 1 < row.val; omega
  have ratio := LllQualityNorms62.general_lovasz_ratio parameter.value (state.mu row (previous row))
    (state.norms (previous row)) (state.norms row) (valid.positive _) (reduced.1 row _ before) (reduced.2 row positive)
  simpa only [(constants parameter).2.2.2.2.1] using ratio

theorem adjacent_upper {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (row : Fin m) (positive : 0 < row.val) : state.norms (previous row) ≤ alpha parameter * state.norms row := by
  have lower := adjacent_lower parameter state valid reduced row positive
  have scaled := mul_le_mul_of_nonneg_left lower (le_of_lt (lt_trans (by norm_num : (0 : Rat) < 1) (constants parameter).2.2.1))
  have reciprocal : alpha parameter * rho parameter = 1 := by rw [mul_comm]; exact (constants parameter).2.2.2.1
  simpa only [← mul_assoc, reciprocal, one_mul] using scaled

theorem pairwise_norms {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (left right : Fin m) (order : left ≤ right) :
    state.norms left ≤ alpha parameter ^ (right.val - left.val) * state.norms right := by
  generalize equation : right.val - left.val = distance
  induction distance generalizing right with
  | zero =>
    have same : left = right := Fin.ext (by omega)
    subst right
    simp only [pow_zero, one_mul]
    exact le_rfl
  | succ distance ih =>
    have positive : 0 < right.val := by omega
    have priorOrder : left ≤ previous right := by change left.val ≤ right.val - 1; omega
    have priorDistance : (previous right).val - left.val = distance := by change right.val - 1 - left.val = distance; omega
    have prior := ih (previous right) priorOrder priorDistance
    have adjacent := adjacent_upper parameter state valid reduced right positive
    calc
      _ ≤ alpha parameter ^ distance * state.norms (previous right) := prior
      _ ≤ alpha parameter ^ distance * (alpha parameter * state.norms right) := mul_le_mul_of_nonneg_left adjacent (pow_nonneg (alpha_nonnegative parameter) _)
      _ = alpha parameter ^ (distance + 1) * state.norms right := by rw [pow_succ]; ring

def factor (count : Nat) : Rat := 1 + (1 / 4 : Rat) * ∑ i : Fin count, alpha parameter ^ (count - i.val)

theorem factor_zero : factor parameter 0 = 1 := by simp [factor]

theorem factor_succ (count : Nat) : factor parameter (count + 1) = factor parameter count + alpha parameter ^ (count + 1) / 4 := by
  unfold factor
  rw [Fin.sum_univ_succ]
  have tail : (∑ i : Fin count, alpha parameter ^ (count + 1 - i.succ.val)) = ∑ i : Fin count, alpha parameter ^ (count - i.val) := by
    apply Finset.sum_congr rfl
    intro i _
    congr 1
    simp only [Fin.val_succ, Nat.add_sub_add_right]
  rw [tail]
  simp only [Fin.val_zero, Nat.sub_zero]
  ring

theorem factor_upper (count : Nat) : factor parameter count ≤ alpha parameter ^ count := by
  induction count with
  | zero => rw [factor_zero parameter, pow_zero]
  | succ count ih =>
    rw [factor_succ parameter, pow_succ]
    have powerNonnegative : (0 : Rat) ≤ alpha parameter ^ count := pow_nonneg (alpha_nonnegative parameter) count
    have scaled := mul_le_mul_of_nonneg_left (constants parameter).2.2.2.2.2 powerNonnegative
    nlinarith


theorem weighted_coefficient_bound {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (row column : Fin m) (before : column < row) :
    state.mu row column * state.mu row column * state.norms column ≤
      (1 / 4 : Rat) * alpha parameter ^ (row.val - column.val) * state.norms row := by
  have square := LllQualityNorms62.half_size_square (state.mu row column) (reduced.1 row column before)
  have chain := pairwise_norms parameter state valid reduced column row (le_of_lt before)
  have result := mul_le_mul square chain (le_of_lt (valid.positive column)) (by norm_num : (0 : Rat) ≤ 1 / 4)
  simpa only [mul_assoc] using result

theorem row_factor_bound {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state) (row : Fin m) :
    norm (rationalize (state.basis row)) ≤ factor parameter row.val * state.norms row := by
  have terms : (∑ column : Fin row.val, state.mu row ⟨column.val, lt_trans column.isLt row.isLt⟩ *
      state.mu row ⟨column.val, lt_trans column.isLt row.isLt⟩ * state.norms ⟨column.val, lt_trans column.isLt row.isLt⟩) ≤
      ∑ column : Fin row.val, (1 / 4 : Rat) * alpha parameter ^ (row.val - column.val) * state.norms row := by
    apply Finset.sum_le_sum
    intro column _
    exact weighted_coefficient_bound parameter state valid reduced row _ column.isLt
  have expansion : factor parameter row.val * state.norms row =
      state.norms row + ∑ column : Fin row.val, (1 / 4 : Rat) * alpha parameter ^ (row.val - column.val) * state.norms row := by
    simp only [factor, add_mul, one_mul, Finset.mul_sum, Finset.sum_mul, mul_assoc]
  rw [basis_norm_prefix state valid row, expansion]
  exact add_le_add le_rfl terms

theorem row_norm_bound {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state) (row : Fin m) :
    norm (rationalize (state.basis row)) ≤ alpha parameter ^ row.val * state.norms row := by
  exact le_trans (row_factor_bound parameter state valid reduced row)
    (mul_le_mul_of_nonneg_right (factor_upper parameter row.val) (le_of_lt (valid.positive row)))

theorem row_norm_up_to {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (row later : Fin m) (order : row ≤ later) :
    norm (rationalize (state.basis row)) ≤ alpha parameter ^ later.val * state.norms later := by
  have initial := row_norm_bound parameter state valid reduced row
  have chain := pairwise_norms parameter state valid reduced row later order
  have powerNonnegative : (0 : Rat) ≤ alpha parameter ^ row.val := pow_nonneg (alpha_nonnegative parameter) row.val
  have scaled := mul_le_mul_of_nonneg_left chain powerNonnegative
  have exponent : row.val + (later.val - row.val) = later.val := by omega
  calc
    _ ≤ alpha parameter ^ row.val * (alpha parameter ^ (later.val - row.val) * state.norms later) := le_trans initial scaled
    _ = alpha parameter ^ later.val * state.norms later := by rw [← mul_assoc, ← pow_add, exponent]


theorem finite_power_bound {m : Nat} (index : Fin m) : alpha parameter ^ index.val ≤ alpha parameter ^ (m - 1) := by
  exact pow_le_pow_right₀ (le_of_lt (constants parameter).2.2.1) (by have := index.isLt; omega)

theorem quality_below_support {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (weights : Fin m → Int) (largest row : Fin m) (alive : weights largest ≠ 0)
    (aboveZero : ∀ i, largest < i → weights i = 0) (order : row ≤ largest) :
    norm (rationalize (state.basis row)) ≤ alpha parameter ^ (m - 1) * norm (rationalize (integerCombination state.basis weights)) := by
  have rowBound := row_norm_up_to parameter state valid reduced row largest order
  have component := top_norm_bound state valid weights largest alive aboveZero
  have scaled := mul_le_mul_of_nonneg_left component
    (show (0 : Rat) ≤ alpha parameter ^ largest.val from pow_nonneg (alpha_nonnegative parameter) _)
  have enlarged := mul_le_mul_of_nonneg_right (finite_power_bound parameter largest)
    (norm_nonnegative (rationalize (integerCombination state.basis weights)))
  exact le_trans (le_trans rowBound scaled) enlarged

theorem first_vector_quality {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (first : Fin m) (zero : first.val = 0) (vector : Fin n → Int)
    (member : vector ∈ lattice state.basis) (nonzero : vector ≠ 0) :
    norm (rationalize (state.basis first)) ≤ alpha parameter ^ (m - 1) * norm (rationalize vector) := by
  obtain ⟨index, component⟩ := nonzero_lattice_norm_bound state valid vector member nonzero
  have order : first ≤ index := by change first.val ≤ index.val; omega
  have compared := row_norm_up_to parameter state valid reduced first index order
  have scaled := mul_le_mul_of_nonneg_left component
    (show (0 : Rat) ≤ alpha parameter ^ index.val from pow_nonneg (alpha_nonnegative parameter) _)
  have enlarged := mul_le_mul_of_nonneg_right (finite_power_bound parameter index) (norm_nonnegative (rationalize vector))
  exact le_trans (le_trans compared scaled) enlarged



theorem independent_combination_quality {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (row : Fin m) (weights : Fin (row.val + 1) → Fin m → Int)
    (independent : LinearIndependent Rat (fun j => rationalize (integerCombination state.basis (weights j)))) :
    ∃ j, norm (rationalize (state.basis row)) ≤ alpha parameter ^ (m - 1) * norm (rationalize (integerCombination state.basis (weights j))) := by
  obtain ⟨j, index, after, alive⟩ := independent_has_tail state.basis (Nat.le_of_lt row.isLt) weights independent
  obtain ⟨largest, largestAlive, aboveZero⟩ := largest_coordinate (weights j) ⟨index, alive⟩
  have indexBound : index ≤ largest := by
    by_contra notLe
    exact alive (aboveZero index (lt_of_not_ge notLe))
  have rowBound : row ≤ largest := by change row.val ≤ largest.val; omega
  exact ⟨j, quality_below_support parameter state valid reduced (weights j) largest row largestAlive aboveZero rowBound⟩

theorem independent_lattice_quality {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (row : Fin m) (vectors : Fin (row.val + 1) → Fin n → Int)
    (members : ∀ j, vectors j ∈ lattice state.basis)
    (independent : LinearIndependent Rat (fun j => rationalize (vectors j))) :
    ∃ j, norm (rationalize (state.basis row)) ≤ alpha parameter ^ (m - 1) * norm (rationalize (vectors j)) := by
  classical
  let weights j := Classical.choose ((lattice_coordinates state.basis (vectors j)).mp (members j))
  have same j : integerCombination state.basis (weights j) = vectors j :=
    Classical.choose_spec ((lattice_coordinates state.basis (vectors j)).mp (members j))
  have combinations : (fun j => rationalize (integerCombination state.basis (weights j))) =
      (fun j => rationalize (vectors j)) := by funext j; rw [same]
  obtain ⟨j, bound⟩ := independent_combination_quality parameter state valid reduced row weights (by rwa [combinations])
  exact ⟨j, by simpa only [same] using bound⟩

theorem independent_radius_quality {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (row : Fin m) (vectors : Fin (row.val + 1) → Fin n → Int)
    (members : ∀ j, vectors j ∈ lattice state.basis)
    (independent : LinearIndependent Rat (fun j => rationalize (vectors j))) (radius : Rat)
    (bounded : ∀ j, norm (rationalize (vectors j)) ≤ radius) :
    norm (rationalize (state.basis row)) ≤ alpha parameter ^ (m - 1) * radius := by
  obtain ⟨j, approximation⟩ := independent_lattice_quality parameter state valid reduced row vectors members independent
  exact le_trans approximation (mul_le_mul_of_nonneg_left (bounded j)
    (show (0 : Rat) ≤ alpha parameter ^ (m - 1) from pow_nonneg (alpha_nonnegative parameter) _))


theorem successive_minimum_quality {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state) (row : Fin m) :
    norm (rationalize (state.basis row)) ≤ alpha parameter ^ (m - 1) *
      (minimum state.basis (rational_basis_independent state valid) (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat) := by
  obtain ⟨vectors, members, independent, bounds⟩ := minimum_admissible state.basis (rational_basis_independent state valid)
    (row.val + 1) (Nat.succ_le_of_lt row.isLt)
  apply independent_radius_quality parameter state valid reduced row vectors members independent
  intro i
  have cast : (lengthSquared (vectors i) : Rat) ≤
      (minimum state.basis (rational_basis_independent state valid) (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat) := by
    exact_mod_cast bounds i
  rwa [length_squared_cast] at cast


theorem power_product (count : Nat) : (∏ i : Fin count, alpha parameter ^ i.val) = alpha parameter ^ (count * (count - 1) / 2) := by
  rw [Finset.prod_pow_eq_pow_sum, LllDeterminantQuality62.index_sum]

theorem weighted_prefix_product {m n count : Nat} (state : State m n) (valid : Valid state) (bounded : count ≤ m) :
    (∏ i : Fin count, alpha parameter ^ i.val * state.norms (i.castLE bounded)) =
      alpha parameter ^ (count * (count - 1) / 2) * ((gram state.basis count bounded).det : Rat) := by
  rw [Finset.prod_mul_distrib, power_product parameter, ← determinant_eq_norm_product state valid bounded]

theorem prefix_row_product {m n count : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (bounded : count ≤ m) :
    (∏ i : Fin count, norm (rationalize (state.basis (i.castLE bounded)))) ≤
      alpha parameter ^ (count * (count - 1) / 2) * ((gram state.basis count bounded).det : Rat) := by
  calc
    _ ≤ ∏ i : Fin count, alpha parameter ^ i.val * state.norms (i.castLE bounded) := by
      apply Finset.prod_le_prod₀
      · intro i _
        exact norm_nonnegative _
      · intro i _
        exact row_norm_bound parameter state valid reduced (i.castLE bounded)
    _ = _ := weighted_prefix_product parameter state valid bounded

theorem prefix_first_power {m n count : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (bounded : count ≤ m) (first : Fin m) (zero : first.val = 0) :
    norm (rationalize (state.basis first)) ^ count ≤
      alpha parameter ^ (count * (count - 1) / 2) * ((gram state.basis count bounded).det : Rat) := by
  have each (i : Fin count) : norm (rationalize (state.basis first)) ≤ alpha parameter ^ i.val * state.norms (i.castLE bounded) := by
    have order : first ≤ i.castLE bounded := by change first.val ≤ i.val; omega
    have chain := pairwise_norms parameter state valid reduced first (i.castLE bounded) order
    rw [first_row_norm state valid first zero]
    simpa only [zero, Nat.sub_zero, Fin.val_castLE] using chain
  calc
    _ = ∏ _i : Fin count, norm (rationalize (state.basis first)) := by simp
    _ ≤ ∏ i : Fin count, alpha parameter ^ i.val * state.norms (i.castLE bounded) := by
      exact Finset.prod_le_prod₀ (fun _ _ => norm_nonnegative (rationalize (state.basis first))) (fun i _ => each i)
    _ = _ := weighted_prefix_product parameter state valid bounded

theorem full_row_product {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state) :
    (∏ i : Fin m, norm (rationalize (state.basis i))) ≤
      alpha parameter ^ (m * (m - 1) / 2) * ((gram state.basis m le_rfl).det : Rat) := by
  have self (i : Fin m) : i.castLE (le_refl m) = i := Fin.ext rfl
  simpa only [self] using prefix_row_product parameter state valid reduced (le_refl m)

theorem full_first_power {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (first : Fin m) (zero : first.val = 0) :
    norm (rationalize (state.basis first)) ^ m ≤
      alpha parameter ^ (m * (m - 1) / 2) * ((gram state.basis m le_rfl).det : Rat) :=
  prefix_first_power parameter state valid reduced le_rfl first zero


theorem iteration_volume {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    volumeSquared (iteration parameter state index lower upper).1 = volumeSquared state := by
  dsimp only [iteration]
  split
  · exact descending_volume state valid ⟨index, upper⟩ index le_rfl
  · rw [swap_volume _ (prefix_preserves_valid state valid _ index le_rfl) _ _ (by simp; omega)]
    exact descending_volume state valid ⟨index, upper⟩ index le_rfl

theorem execution_volume {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution parameter state index finalState steps) : Valid state → volumeSquared finalState = volumeSquared state := by
  induction execution with
  | done => intro _; rfl
  | step state index lower upper finalState steps tail ih =>
    intro valid
    exact (ih (iteration_preserves_valid parameter state valid index lower upper)).trans (iteration_volume parameter state valid index lower upper)

theorem complete_volume {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    volumeSquared (reduceIndependent parameter basis independent).state = ((gram basis m le_rfl).det : Rat) := by
  by_cases nonempty : 1 ≤ m
  · exact execution_volume parameter (nonempty_source_execution parameter basis independent nonempty) (initialized_valid basis independent)
  · simp only [reduceIndependent, dite_eq_right nonempty, volumeSquared, initialState]

theorem source_first_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (first : Fin m) (zero : first.val = 0) (vector : Fin n → Int)
    (member : vector ∈ lattice basis) (nonzero : vector ≠ 0) :
    norm (rationalize ((reduceIndependent parameter basis independent).state.basis first)) ≤
      alpha parameter ^ (m - 1) * norm (rationalize vector) := by
  have result := reduction_correct parameter basis independent
  apply first_vector_quality parameter _ result.1 result.2.1 first zero vector _ nonzero
  rwa [result.2.2.1]

theorem source_successive_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (row : Fin m) :
    norm (rationalize ((reduceIndependent parameter basis independent).state.basis row)) ≤
      alpha parameter ^ (m - 1) *
        (minimum basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat) := by
  have result := reduction_correct parameter basis independent
  have reduced := successive_minimum_quality parameter _ result.1 result.2.1 row
  have same := minimum_lattice_congr _ basis (rational_basis_independent _ result.1) independent
    result.2.2.1 (row.val + 1) (Nat.succ_le_of_lt row.isLt) (Nat.succ_le_of_lt row.isLt)
  rwa [same] at reduced

theorem source_full_product {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    (∏ i : Fin m, norm (rationalize ((reduceIndependent parameter basis independent).state.basis i))) ≤
      alpha parameter ^ (m * (m - 1) / 2) * ((gram basis m le_rfl).det : Rat) := by
  have result := reduction_correct parameter basis independent
  have bounded := full_row_product parameter _ result.1 result.2.1
  change _ ≤ alpha parameter ^ _ * volumeSquared _ at bounded
  rw [complete_volume parameter basis independent] at bounded
  exact bounded

theorem source_real_successive_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (row : Fin m) :
    LllEuclideanMinima62.realSquared ((reduceIndependent parameter basis independent).state.basis row) ≤
      (alpha parameter : Real) ^ (m - 1) *
        (minimum basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Real) := by
  have rational := source_successive_quality parameter basis independent row
  rw [← length_squared_cast] at rational
  rw [← LllEuclideanMinima62.squared_length_real]
  have realBound := (Rat.cast_le (K := Real)).mpr rational
  simpa only [Rat.cast_natCast, Rat.cast_mul, Rat.cast_pow] using realBound

theorem source_first_power {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (first : Fin m) (zero : first.val = 0) :
    norm (rationalize ((reduceIndependent parameter basis independent).state.basis first)) ^ m ≤
      alpha parameter ^ (m * (m - 1) / 2) * ((gram basis m le_rfl).det : Rat) := by
  have result := reduction_correct parameter basis independent
  have bounded := full_first_power parameter _ result.1 result.2.1 first zero
  change _ ≤ alpha parameter ^ _ * volumeSquared _ at bounded
  rw [complete_volume parameter basis independent] at bounded
  exact bounded

theorem source_real_first_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (first : Fin m) (zero : first.val = 0) (vector : Fin n → Int)
    (member : vector ∈ lattice basis) (nonzero : vector ≠ 0) :
    LllEuclideanMinima62.realSquared ((reduceIndependent parameter basis independent).state.basis first) ≤
      (alpha parameter : Real) ^ (m - 1) * LllEuclideanMinima62.realSquared vector := by
  have rational := source_first_quality parameter basis independent first zero vector member nonzero
  rw [← length_squared_cast, ← length_squared_cast] at rational
  rw [← LllEuclideanMinima62.squared_length_real, ← LllEuclideanMinima62.squared_length_real]
  have realBound := (Rat.cast_le (K := Real)).mpr rational
  simpa only [Rat.cast_natCast, Rat.cast_mul, Rat.cast_pow] using realBound

end Cryptopals.LllParameterQuality62
