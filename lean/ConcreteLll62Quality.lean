import LllCompleteQuality62
import LllExposureGapAudit62
import ConcreteLll62PolynomialWork

set_option autoImplicit false

/-! Quality of the actual computed published-basis reduction. The
geometric exposure premise remains explicit; its stronger all-vector
variant is certified impossible in this dimension. -/
namespace Cryptopals.ConcreteLll62Quality

open LllReductionState62 LllGramSchmidtUpdates62 LllCompleteReduction62
open LllQualityNorms62 LllSuccessiveMinima62 LllCompleteQuality62
open LllGramDeterminant62 LllVolumePreservation62 LllPrimitiveExposure62
open LllPolynomialWork62 LllExpandedWorkPolynomial62
open ConcreteLll62ReductionState ConcreteLll62Termination ConcreteLll62PolynomialWork
open IntegerLatticeRowOperations
open scoped BigOperators

theorem published_first_quality (vector : Fin 22 → Int) (member : vector ∈ lattice basis) (nonzero : vector ≠ 0) :
    norm (rationalize ((reduceIndependent basis published_independent).state.basis ⟨0, by norm_num⟩)) ≤
      alpha ^ 21 * norm (rationalize vector) :=
  source_first_quality basis published_independent ⟨0, by norm_num⟩ rfl vector member nonzero

theorem published_successive_quality (row : Fin 22) :
    norm (rationalize ((reduceIndependent basis published_independent).state.basis row)) ≤ alpha ^ 21 *
      (minimum basis published_independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat) :=
  source_successive_quality basis published_independent row

theorem published_product_quality :
    (∏ row : Fin 22, norm (rationalize ((reduceIndependent basis published_independent).state.basis row))) ≤
      alpha ^ 231 * ((gram basis 22 le_rfl).det : Rat) := source_product_quality basis published_independent

theorem published_first_power_quality :
    norm (rationalize ((reduceIndependent basis published_independent).state.basis ⟨0, by norm_num⟩)) ^ 22 ≤
      alpha ^ 231 * ((gram basis 22 le_rfl).det : Rat) :=
  source_first_power_quality basis published_independent ⟨0, by norm_num⟩ rfl

theorem published_volume : volumeSquared (reduceIndependent basis published_independent).state = ((gram basis 22 le_rfl).det : Rat) :=
  complete_volume basis published_independent

theorem published_quality_with_work :
    (∀ row : Fin 22, norm (rationalize ((reduceIndependent basis published_independent).state.basis row)) ≤ alpha ^ 21 *
      (minimum basis published_independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat)) ∧
      cost basis published_independent 133 ≤ coefficientSum * 178 ^ 11 := by
  have result := source_quality_with_work basis published_independent 133 input_entry_height
  rwa [published_sizes.1] at result

theorem published_strong_gap_impossible (vector : Fin 22 → Int) (member : vector ∈ lattice basis) (nonzero : vector ≠ 0) :
    ¬LllVectorQuality62.ExposureGap basis vector :=
  LllExposureGapAudit62.all_vector_gap_impossible_from_six basis vector member nonzero (by norm_num)

theorem published_direction_exposure (vector : Fin 22 → Int) (member : vector ∈ lattice basis)
    (nonzero : vector ≠ 0) (gap : DirectionGap basis vector) :
    (reduceIndependent basis published_independent).state.basis ⟨0, by norm_num⟩ = vector ∨
      (reduceIndependent basis published_independent).state.basis ⟨0, by norm_num⟩ = -vector :=
  source_direction_exposure basis published_independent ⟨0, by norm_num⟩ rfl vector member nonzero gap

end Cryptopals.ConcreteLll62Quality
