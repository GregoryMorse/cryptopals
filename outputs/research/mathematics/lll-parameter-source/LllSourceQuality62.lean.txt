import LllParameterDefault62
import LllQualitySlack62

set_option autoImplicit false

/-! Row-specific approximation and full determinant bounds for the
actual, initialized LLL reduction of an integer basis. -/
namespace Cryptopals.LllSourceQuality62

open IntegerLatticeRowOperations LllGramDeterminant62 LllGramSchmidtUpdates62
open LllIntegerCoordinates62 LllParameterControl62 LllParameterQuality62
open LllParameterTermination62 LllReductionState62 LllSuccessiveMinima62
open LllVolumePreservation62 (volumeSquared)
open scoped BigOperators

variable (parameter : Parameter)

/-- Squared-length approximation factor for one zero-based row. -/
def successiveFactor {m : Nat} (row : Fin m) : Rat :=
  factor parameter row.val * alpha parameter ^ (m - 1 - row.val)

private theorem factor_positive (count : Nat) : 0 < factor parameter count := by
  have nonnegative : 0 ≤ ∑ i : Fin count, alpha parameter ^ (count - i.val) :=
    Finset.sum_nonneg (fun _ _ => pow_nonneg (alpha_nonnegative parameter) _)
  unfold factor
  exact add_pos_of_pos_of_nonneg zero_lt_one (mul_nonneg (by norm_num) nonnegative)

private theorem successive_factor_nonnegative {m : Nat} (row : Fin m) :
    0 ≤ successiveFactor parameter row :=
  mul_nonneg (le_of_lt (factor_positive parameter row.val)) (pow_nonneg (alpha_nonnegative parameter) _)

theorem successive_factor_strict {m : Nat} (row : Fin m) (positive : 0 < row.val) :
    successiveFactor parameter row < alpha parameter ^ (m - 1) := by
  have powerPositive : 0 < alpha parameter ^ (m - 1 - row.val) :=
    pow_pos (zero_lt_one.trans (constants parameter).2.2.1) _
  calc
    _ < alpha parameter ^ row.val * alpha parameter ^ (m - 1 - row.val) :=
      mul_lt_mul_of_pos_right (LllQualitySlack62.factor_lt_power parameter positive) powerPositive
    _ = _ := by
      rw [← pow_add]
      congr 1
      have := row.isLt
      omega

private theorem row_to_support {m n : Nat} (state : State m n) (valid : Valid state)
    (reduced : IsReduced parameter state) (row largest : Fin m) (order : row ≤ largest) :
    norm (rationalize (state.basis row)) ≤ successiveFactor parameter row * state.norms largest := by
  have exponent : largest.val - row.val ≤ m - 1 - row.val := by have := largest.isLt; omega
  have growth := pow_le_pow_right₀ (le_of_lt (constants parameter).2.2.1) exponent
  have higher := mul_le_mul_of_nonneg_right growth (le_of_lt (valid.positive largest))
  calc
    _ ≤ factor parameter row.val * state.norms row :=
      row_factor_bound parameter state valid reduced row
    _ ≤ factor parameter row.val * (alpha parameter ^ (m - 1 - row.val) * state.norms largest) :=
      mul_le_mul_of_nonneg_left
        ((pairwise_norms parameter state valid reduced row largest order).trans higher)
        (le_of_lt (factor_positive parameter row.val))
    _ = _ := by rw [successiveFactor, mul_assoc]

private theorem row_with_independent_competitors {m n : Nat} (state : State m n)
    (valid : Valid state) (reduced : IsReduced parameter state) (row : Fin m)
    (vectors : Fin (row.val + 1) → Fin n → Int)
    (members : ∀ j, vectors j ∈ lattice state.basis)
    (independent : LinearIndependent Rat (fun j => rationalize (vectors j))) :
    ∃ j, norm (rationalize (state.basis row)) ≤ successiveFactor parameter row * norm (rationalize (vectors j)) := by
  classical
  choose weights realization using fun j => (lattice_coordinates state.basis (vectors j)).mp (members j)
  have combinationsIndependent :
      LinearIndependent Rat (fun j => rationalize (integerCombination state.basis (weights j))) := by
    simpa only [realization] using independent
  obtain ⟨j, index, atOrAfter, present⟩ :=
    LllIndependentCompetitors62.independent_has_tail state.basis (Nat.le_of_lt row.isLt)
      weights combinationsIndependent
  obtain ⟨largest, supported, laterZero⟩ := largest_coordinate (weights j) ⟨index, present⟩
  have indexOrder : index ≤ largest := le_of_not_gt fun earlier => present (laterZero index earlier)
  have rowOrder : row ≤ largest := (show row ≤ index from atOrAfter).trans indexOrder
  have lower := top_norm_bound state valid (weights j) largest supported laterZero
  rw [realization j] at lower
  exact ⟨j, (row_to_support parameter state valid reduced row largest rowOrder).trans
    (mul_le_mul_of_nonneg_left lower (successive_factor_nonnegative parameter row))⟩

theorem source_successive_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (row : Fin m) :
    norm (rationalize ((reduceIndependent parameter basis independent).state.basis row)) ≤
      successiveFactor parameter row *
        (minimum basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat) := by
  let result := reduceIndependent parameter basis independent
  have correct := reduction_correct parameter basis independent
  obtain ⟨vectors, members, vectorsIndependent, lengths⟩ :=
    minimum_admissible basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt)
  have finalMembers : ∀ j, vectors j ∈ lattice result.state.basis := by
    intro j
    rw [show lattice result.state.basis = lattice basis from correct.2.2.1]
    exact members j
  obtain ⟨j, estimate⟩ := row_with_independent_competitors parameter result.state correct.1 correct.2.1
    row vectors finalMembers vectorsIndependent
  have length : (lengthSquared (vectors j) : Rat) ≤
      (minimum basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat) := by
    exact_mod_cast lengths j
  rw [length_squared_cast] at length
  exact estimate.trans (mul_le_mul_of_nonneg_left length (successive_factor_nonnegative parameter row))

theorem source_real_successive_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (row : Fin m) :
    LllEuclideanMinima62.realSquared ((reduceIndependent parameter basis independent).state.basis row) ≤
      (successiveFactor parameter row : Real) *
        (minimum basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Real) := by
  have rational := source_successive_quality parameter basis independent row
  rw [← length_squared_cast] at rational
  rw [← LllEuclideanMinima62.squared_length_real]
  simpa only [Rat.cast_natCast, Rat.cast_mul] using (Rat.cast_le (K := Real)).mpr rational

theorem source_full_product_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    (∏ i : Fin m, norm (rationalize ((reduceIndependent parameter basis independent).state.basis i))) ≤
      (∏ i : Fin m, factor parameter i.val) * ((gram basis m le_rfl).det : Rat) := by
  let state := (reduceIndependent parameter basis independent).state
  have correct := reduction_correct parameter basis independent
  have selfCast (i : Fin m) : i.castLE (Nat.le_refl m) = i := Fin.ext rfl
  have volume : volumeSquared state = ∏ i : Fin m, state.norms i := by
    simpa only [volumeSquared, selfCast] using determinant_eq_norm_product state correct.1 (Nat.le_refl m)
  have preserved : volumeSquared state = ((gram basis m le_rfl).det : Rat) :=
    complete_volume parameter basis independent
  calc
    _ ≤ ∏ i : Fin m, factor parameter i.val * state.norms i := by
      apply Finset.prod_le_prod₀
      · intro i _
        exact norm_nonnegative _
      · intro i _
        exact row_factor_bound parameter state correct.1 correct.2.1 i
    _ = _ := by rw [Finset.prod_mul_distrib, ← volume, preserved]

/-- The same returned result satisfies the row and determinant estimates
and the input-height bound on the number of iterations. -/
theorem source_quality_and_iteration_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    let result := reduceIndependent parameter basis independent
    (∀ row : Fin m,
      LllEuclideanMinima62.realSquared (result.state.basis row) ≤
        (successiveFactor parameter row : Real) *
          (minimum basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Real)) ∧
    (∏ i : Fin m, norm (rationalize (result.state.basis i))) ≤
      (∏ i : Fin m, factor parameter i.val) * ((gram basis m le_rfl).det : Rat) ∧
    result.iterations ≤ m - 1 +
      2 * (LllParameterQuantitative62.halvingBlock parameter * LllInputHeight62.bitBudget m n height) :=
  ⟨source_real_successive_quality parameter basis independent,
    source_full_product_bound parameter basis independent,
    LllParameterQuantitative62.reduction_polynomial_iteration_bound parameter basis independent height entries⟩

theorem default_source_successive_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (row : Fin m) :
    LllEuclideanMinima62.realSquared ((LllCompleteReduction62.reduceIndependent basis independent).state.basis row) ≤
      (successiveFactor defaultParameter row : Real) *
        (minimum basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Real) := by
  rw [← LllParameterDefault62.reduction_default]
  exact source_real_successive_quality defaultParameter basis independent row

end Cryptopals.LllSourceQuality62
