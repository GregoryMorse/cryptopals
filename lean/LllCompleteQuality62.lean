import LllPrimitiveExposure62
import LllVolumePreservation62
import LllExpandedWorkPolynomial62

set_option autoImplicit false

/-! The actual computed reducer supplies every quality premise. These
endpoints refer to the original input lattice and determinant; no supplied
successful output, branch trace or shortest-vector oracle is an input. -/
namespace Cryptopals.LllCompleteQuality62

open LllReductionState62 LllGramSchmidtUpdates62 LllCompleteReduction62 LllReducedPrefix62
open LllQualityNorms62 LllQualityRows62 LllVectorQuality62 LllDeterminantQuality62
open LllSuccessiveMinima62 LllPrimitiveExposure62 LllVolumePreservation62
open LllGramDeterminant62 LllPolynomialWork62 LllExpandedWorkPolynomial62
open IntegerLatticeRowOperations
open scoped BigOperators

theorem source_row_nonzero {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (row : Fin m) :
    (reduceIndependent basis independent).state.basis row ≠ 0 :=
  row_nonzero _ (reduction_correct basis independent).1 row

theorem source_row_member {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (row : Fin m) :
    (reduceIndependent basis independent).state.basis row ∈ lattice basis := by
  have member := row_in_lattice (reduceIndependent basis independent).state row
  rwa [reduction_preserves_lattice basis independent] at member

theorem source_first_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (first : Fin m) (zero : first.val = 0) (vector : Fin n → Int) (member : vector ∈ lattice basis) (nonzero : vector ≠ 0) :
    norm (rationalize ((reduceIndependent basis independent).state.basis first)) ≤ alpha ^ (m - 1) * norm (rationalize vector) := by
  apply first_vector_quality _ (reduction_correct basis independent).1 (reduction_returns_reduced basis independent) first zero vector
  · rwa [reduction_preserves_lattice basis independent]
  · exact nonzero

theorem source_minimum_invariant {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (count : Nat) (bounded : count ≤ m) :
    minimum (reduceIndependent basis independent).state.basis (reduction_preserves_independence basis independent) count bounded =
      minimum basis independent count bounded := by
  exact minimum_lattice_congr _ _ (reduction_preserves_independence basis independent) independent
    (reduction_preserves_lattice basis independent) count bounded bounded

theorem source_successive_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (row : Fin m) :
    norm (rationalize ((reduceIndependent basis independent).state.basis row)) ≤ alpha ^ (m - 1) *
      (minimum basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat) := by
  have result := successive_minimum_quality (reduceIndependent basis independent).state (reduction_correct basis independent).1
    (reduction_returns_reduced basis independent) row
  rw [source_minimum_invariant basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt)] at result
  exact result

theorem source_product_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    (∏ row : Fin m, norm (rationalize ((reduceIndependent basis independent).state.basis row))) ≤
      alpha ^ (m * (m - 1) / 2) * ((gram basis m le_rfl).det : Rat) := by
  have result := full_row_product (reduceIndependent basis independent).state (reduction_correct basis independent).1
    (reduction_returns_reduced basis independent)
  change _ ≤ alpha ^ (m * (m - 1) / 2) * volumeSquared (reduceIndependent basis independent).state at result
  rwa [complete_volume basis independent] at result

theorem source_first_power_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (first : Fin m) (zero : first.val = 0) :
    norm (rationalize ((reduceIndependent basis independent).state.basis first)) ^ m ≤
      alpha ^ (m * (m - 1) / 2) * ((gram basis m le_rfl).det : Rat) := by
  have result := full_first_power (reduceIndependent basis independent).state (reduction_correct basis independent).1
    (reduction_returns_reduced basis independent) first zero
  change _ ≤ alpha ^ (m * (m - 1) / 2) * volumeSquared (reduceIndependent basis independent).state at result
  rwa [complete_volume basis independent] at result

theorem source_direction_exposure {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (first : Fin m) (zero : first.val = 0) (vector : Fin n → Int) (member : vector ∈ lattice basis) (nonzero : vector ≠ 0)
    (gap : DirectionGap basis vector) :
    (reduceIndependent basis independent).state.basis first = vector ∨ (reduceIndependent basis independent).state.basis first = -vector := by
  apply direction_gap_exposes _ (reduction_correct basis independent).1 (reduction_returns_reduced basis independent) first zero vector
  · rwa [reduction_preserves_lattice basis independent]
  · exact nonzero
  · intro competitor belongs outside
    apply gap competitor _ outside
    rwa [reduction_preserves_lattice basis independent] at belongs

theorem source_quality_with_work {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    (∀ row : Fin m, norm (rationalize ((reduceIndependent basis independent).state.basis row)) ≤ alpha ^ (m - 1) *
      (minimum basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat)) ∧
      cost basis independent height ≤ coefficientSum * inputSize m n height ^ 11 := by
  exact ⟨source_successive_quality basis independent, source_program_degree_eleven basis independent height entries⟩

end Cryptopals.LllCompleteQuality62
