import LllSuccessiveMinima62

set_option autoImplicit false

/-! A basis row is primitive relative to its own lattice. A useful
quantitative exposure gap excludes every integer multiple of the target,
then primitivity gives the two signs. No challenge-data gap is assumed. -/
namespace Cryptopals.LllPrimitiveExposure62

open LllReductionState62 LllGramSchmidtUpdates62 LllReducedPrefix62 LllIntegerCoordinates62
open LllVectorQuality62 LllQualityNorms62 IntegerLatticeRowOperations
open scoped BigOperators

def unitWeights {m : Nat} (row : Fin m) : Fin m → Int := fun i => if i = row then 1 else 0

def DirectionGap {m n : Nat} (basis : Fin m → Fin n → Int) (vector : Fin n → Int) : Prop :=
  ∀ competitor, competitor ∈ lattice basis → (¬∃ multiple : Int, competitor = multiple • vector) →
    alpha ^ (m - 1) * norm (rationalize vector) < norm (rationalize competitor)

theorem coordinates_unique {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m → Int) (same : integerCombination state.basis left = integerCombination state.basis right) : left = right := by
  have vanishes : (∑ i, ((left i : Rat) - (right i : Rat)) • rationalize (state.basis i)) = 0 := by
    simp only [sub_smul, Finset.sum_sub_distrib]
    rw [← rationalize_combination, ← rationalize_combination, same, sub_self]
  have zero := (Fintype.linearIndependent_iff.mp (rational_basis_independent state valid)) _ vanishes
  funext i
  have cast : (left i : Rat) = (right i : Rat) := sub_eq_zero.mp (zero i)
  exact_mod_cast cast

theorem unit_combination {m n : Nat} (basis : Fin m → Fin n → Int) (row : Fin m) :
    integerCombination basis (unitWeights row) = basis row := by
  classical
  simp [integerCombination, unitWeights]

theorem scaled_combination {m n : Nat} (basis : Fin m → Fin n → Int) (weights : Fin m → Int) (multiple : Int) :
    multiple • integerCombination basis weights = integerCombination basis (fun i => multiple * weights i) := by
  simp only [integerCombination, Finset.smul_sum, mul_smul]

theorem integer_unit_product (left right : Int) (product : left * right = 1) : left = 1 ∨ left = -1 := by
  have divides : left ∣ 1 := ⟨right, product.symm⟩
  have negativeDivides : -left ∣ 1 := ⟨-right, by nlinarith⟩
  have upper := Int.le_of_dvd (by norm_num : (0 : Int) < 1) divides
  have lower := Int.le_of_dvd (by norm_num : (0 : Int) < 1) negativeDivides
  have nonzero : left ≠ 0 := by intro zero; simp only [zero, zero_mul] at product; omega
  omega

theorem basis_row_primitive {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m)
    (vector : Fin n → Int) (member : vector ∈ lattice state.basis) (multiple : Int)
    (same : state.basis row = multiple • vector) : multiple = 1 ∨ multiple = -1 := by
  obtain ⟨weights, representation⟩ := (lattice_coordinates state.basis vector).mp member
  have sums : integerCombination state.basis (unitWeights row) = integerCombination state.basis (fun i => multiple * weights i) := by
    rw [unit_combination, ← scaled_combination, representation]
    exact same
  have coordinates := congrFun (coordinates_unique state valid _ _ sums) row
  have product : (1 : Int) = multiple * weights row := by simpa [unitWeights] using coordinates
  exact integer_unit_product multiple (weights row) product.symm

theorem direction_gap_exposes {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (first : Fin m) (zero : first.val = 0) (vector : Fin n → Int) (member : vector ∈ lattice state.basis)
    (nonzero : vector ≠ 0) (gap : DirectionGap state.basis vector) : state.basis first = vector ∨ state.basis first = -vector := by
  classical
  by_cases multiple : ∃ coefficient : Int, state.basis first = coefficient • vector
  · obtain ⟨coefficient, same⟩ := multiple
    rcases basis_row_primitive state valid first vector member coefficient same with positive | negative
    · exact Or.inl (by simpa only [positive, one_smul] using same)
    · exact Or.inr (by simpa only [negative, neg_one_smul] using same)
  · have separated := gap (state.basis first) (row_in_lattice state first) multiple
    have quality := first_vector_quality state valid reduced first zero vector member nonzero
    exact False.elim ((not_lt_of_ge quality) separated)

theorem outside_direction_norm_bound {m n : Nat} (reference : State m n) (valid : Valid reference)
    (first : Fin m) (zero : first.val = 0) (threshold : Rat)
    (separated : ∀ i, 0 < i.val → threshold < reference.norms i)
    (competitor : Fin n → Int) (member : competitor ∈ lattice reference.basis)
    (outside : ¬∃ coefficient : Int, competitor = coefficient • reference.basis first) :
    threshold < norm (rationalize competitor) := by
  have nonzero : competitor ≠ 0 := by
    intro vanishes
    apply outside
    exact ⟨0, by simp only [vanishes, zero_smul]⟩
  obtain ⟨weights, same⟩ := (lattice_coordinates reference.basis competitor).mp member
  obtain ⟨largest, alive, aboveZero⟩ := largest_coordinate weights (nonzero_coordinates reference.basis weights (by rwa [same]))
  have positive : 0 < largest.val := by
    by_contra notPositive
    have largestZero : largest.val = 0 := by omega
    have collapse : integerCombination reference.basis weights = weights first • reference.basis first := by
      unfold integerCombination
      apply Finset.sum_eq_single first
      · intro i _ different
        have indexNonzero : i.val ≠ 0 := by
          intro indexZero
          apply different
          apply Fin.ext
          omega
        have above : largest < i := by
          change largest.val < i.val
          omega
        rw [aboveZero i above, zero_smul]
      · simp
    apply outside
    exact ⟨weights first, by rw [← same, collapse]⟩
  have bounded := top_norm_bound reference valid weights largest alive aboveZero
  rw [same] at bounded
  exact lt_of_lt_of_le (separated largest positive) bounded

theorem direction_gap_from_orthogonal {m n : Nat} (reference : State m n) (valid : Valid reference)
    (first : Fin m) (zero : first.val = 0)
    (separated : ∀ i, 0 < i.val → alpha ^ (m - 1) * norm (rationalize (reference.basis first)) < reference.norms i) :
    DirectionGap reference.basis (reference.basis first) := by
  intro competitor member outside
  exact outside_direction_norm_bound reference valid first zero _ separated competitor member outside

end Cryptopals.LllPrimitiveExposure62
