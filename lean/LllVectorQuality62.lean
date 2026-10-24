import LllIntegerCoordinates62

set_option autoImplicit false

/-! Approximation of arbitrary nonzero integer lattice vectors, and the
quantitative gap condition sufficient to expose one vector up to sign.
The gap condition is explicit and is not asserted for challenge data. -/
namespace Cryptopals.LllVectorQuality62

open LllReductionState62 LllGramSchmidtUpdates62 LllReducedPrefix62 LllNormIdentities62
open LllQualityNorms62 LllQualityRows62 LllIntegerCoordinates62 IntegerLatticeRowOperations

theorem finite_power_bound {m : Nat} (index : Fin m) : alpha ^ index.val ≤ alpha ^ (m - 1) := by
  exact pow_le_pow_right₀ (le_of_lt constants.2.2.1) (by have := index.isLt; omega)

theorem quality_below_support {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (weights : Fin m → Int) (largest row : Fin m) (alive : weights largest ≠ 0)
    (aboveZero : ∀ i, largest < i → weights i = 0) (order : row ≤ largest) :
    norm (rationalize (state.basis row)) ≤ alpha ^ (m - 1) * norm (rationalize (integerCombination state.basis weights)) := by
  have rowBound := row_norm_up_to state valid reduced row largest order
  have component := top_norm_bound state valid weights largest alive aboveZero
  have scaled := mul_le_mul_of_nonneg_left component
    (show (0 : Rat) ≤ alpha ^ largest.val from pow_nonneg (by norm_num [alpha]) _)
  have enlarged := mul_le_mul_of_nonneg_right (finite_power_bound largest)
    (norm_nonnegative (rationalize (integerCombination state.basis weights)))
  exact le_trans (le_trans rowBound scaled) enlarged

theorem first_vector_quality {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (first : Fin m) (zero : first.val = 0) (vector : Fin n → Int)
    (member : vector ∈ lattice state.basis) (nonzero : vector ≠ 0) :
    norm (rationalize (state.basis first)) ≤ alpha ^ (m - 1) * norm (rationalize vector) := by
  obtain ⟨index, component⟩ := nonzero_lattice_norm_bound state valid vector member nonzero
  have order : first ≤ index := by change first.val ≤ index.val; omega
  have compared := row_norm_up_to state valid reduced first index order
  have scaled := mul_le_mul_of_nonneg_left component
    (show (0 : Rat) ≤ alpha ^ index.val from pow_nonneg (by norm_num [alpha]) _)
  have enlarged := mul_le_mul_of_nonneg_right (finite_power_bound index) (norm_nonnegative (rationalize vector))
  exact le_trans (le_trans compared scaled) enlarged

theorem row_nonzero {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m) : state.basis row ≠ 0 := by
  intro zero
  have bounded := orthogonal_norm_le_basis state valid row
  rw [zero] at bounded
  have rationalZero : rationalize (0 : Fin n → Int) = (0 : Vector n) := by funext column; rfl
  have vanishes : norm (rationalize (0 : Fin n → Int)) = 0 := by rw [rationalZero]; simp [norm]
  rw [vanishes] at bounded
  have positive := valid.positive row
  linarith

theorem row_in_lattice {m n : Nat} (state : State m n) (row : Fin m) : state.basis row ∈ lattice state.basis :=
  Submodule.subset_span ⟨row, rfl⟩

def ExposureGap {m n : Nat} (basis : Fin m → Fin n → Int) (vector : Fin n → Int) : Prop :=
  ∀ competitor, competitor ∈ lattice basis → competitor ≠ 0 → competitor ≠ vector → competitor ≠ -vector →
    alpha ^ (m - 1) * norm (rationalize vector) < norm (rationalize competitor)

theorem gap_exposes_up_to_sign {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (first : Fin m) (zero : first.val = 0) (vector : Fin n → Int) (member : vector ∈ lattice state.basis)
    (nonzero : vector ≠ 0) (gap : ExposureGap state.basis vector) : state.basis first = vector ∨ state.basis first = -vector := by
  by_cases same : state.basis first = vector
  · exact Or.inl same
  · by_cases opposite : state.basis first = -vector
    · exact Or.inr opposite
    · have separated := gap (state.basis first) (row_in_lattice state first) (row_nonzero state valid first) same opposite
      have approximation := first_vector_quality state valid reduced first zero vector member nonzero
      exact False.elim ((not_lt_of_ge approximation) separated)

end Cryptopals.LllVectorQuality62
