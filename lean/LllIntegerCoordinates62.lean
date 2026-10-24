import LllQualityRows62
import Mathlib.LinearAlgebra.Finsupp.LinearCombination

set_option autoImplicit false

/-! Integer lattice membership supplies actual integer coordinates. The
largest nonzero coordinate gives a nontrivial orthogonal component and
therefore a lower bound on the vector's squared norm. -/
namespace Cryptopals.LllIntegerCoordinates62

open LllReductionState62 LllGramSchmidtUpdates62 LllNormIdentities62
open IntegerLatticeRowOperations
open scoped BigOperators Matrix

def integerCombination {m n : Nat} (basis : Fin m → Fin n → Int) (weights : Fin m → Int) : Fin n → Int :=
  ∑ i, weights i • basis i

theorem lattice_coordinates {m n : Nat} (basis : Fin m → Fin n → Int) (vector : Fin n → Int) :
    vector ∈ lattice basis ↔ ∃ weights : Fin m → Int, integerCombination basis weights = vector := by
  exact Submodule.mem_span_range_iff_exists_fun Int

theorem rationalize_combination {m n : Nat} (basis : Fin m → Fin n → Int) (weights : Fin m → Int) :
    rationalize (integerCombination basis weights) = ∑ i, (weights i : Rat) • rationalize (basis i) := by
  funext column
  simp only [integerCombination, rationalize, Finset.sum_apply, Pi.smul_apply, smul_eq_mul, Int.cast_sum, Int.cast_mul]

theorem nonzero_coordinates {m n : Nat} (basis : Fin m → Fin n → Int) (weights : Fin m → Int)
    (nonzero : integerCombination basis weights ≠ 0) : ∃ i, weights i ≠ 0 := by
  by_contra absent
  have zero : ∀ i, weights i = 0 := by
    intro i
    by_contra alive
    exact absent ⟨i, alive⟩
  apply nonzero
  simp only [integerCombination, zero, zero_smul, Finset.sum_const_zero]

theorem largest_coordinate {m : Nat} (weights : Fin m → Int) (nonzero : ∃ i, weights i ≠ 0) :
    ∃ largest, weights largest ≠ 0 ∧ ∀ i, largest < i → weights i = 0 := by
  classical
  obtain ⟨index, alive⟩ := nonzero
  let support := Finset.univ.filter (fun i => weights i ≠ 0)
  have inhabited : support.Nonempty := ⟨index, by simp [support, alive]⟩
  let largest := support.max' inhabited
  have largestAlive : weights largest ≠ 0 := by
    have member := support.max'_mem inhabited
    simpa only [support, Finset.mem_filter, Finset.mem_univ, true_and] using member
  refine ⟨largest, largestAlive, ?_⟩
  intro i above
  by_contra notZero
  have member : i ∈ support := by simp [support, notZero]
  exact (not_le_of_gt above) (support.le_max' i member)

theorem top_dot {m n : Nat} (state : State m n) (valid : Valid state) (weights : Fin m → Int)
    (largest : Fin m) (aboveZero : ∀ i, largest < i → weights i = 0) :
    rationalize (integerCombination state.basis weights) ⬝ᵥ state.orthogonal largest =
      (weights largest : Rat) * state.norms largest := by
  rw [rationalize_combination]
  simp only [sum_dotProduct, smul_dotProduct, smul_eq_mul, basis_dot_orthogonal state valid]
  calc
    _ = (weights largest : Rat) * (triangular state.mu largest largest * state.norms largest) := by
      apply Finset.sum_eq_single largest
      · intro i _ different
        by_cases above : largest < i
        · rw [aboveZero i above, Int.cast_zero, zero_mul]
        · have before : i < largest := by omega
          rw [triangular_above _ _ _ before]
          ring
      · simp
    _ = _ := by rw [triangular_diagonal, one_mul]

theorem orthogonal_component_bound {n : Nat} (vector component : Vector n) (weight : Rat)
    (dot : vector ⬝ᵥ component = weight * norm component) :
    weight * weight * norm component ≤ norm vector := by
  have residual := norm_nonnegative (vector - weight • component)
  have expansion : norm (vector - weight • component) = norm vector -
      2 * weight * (vector ⬝ᵥ component) + weight * weight * norm component := by
    simp only [norm, sub_dotProduct, dotProduct_sub, smul_dotProduct, dotProduct_smul, smul_eq_mul]
    rw [dotProduct_comm component vector]
    ring
  rw [expansion, dot] at residual
  nlinarith

theorem integer_square_ge_one (value : Int) (nonzero : value ≠ 0) : (1 : Rat) ≤ (value : Rat) * (value : Rat) := by
  have alternatives : value ≤ -1 ∨ 1 ≤ value := by omega
  rcases alternatives with negative | positive
  · have cast : (value : Rat) ≤ -1 := by exact_mod_cast negative
    nlinarith
  · have cast : (1 : Rat) ≤ value := by exact_mod_cast positive
    nlinarith

theorem top_norm_bound {m n : Nat} (state : State m n) (valid : Valid state) (weights : Fin m → Int)
    (largest : Fin m) (alive : weights largest ≠ 0) (aboveZero : ∀ i, largest < i → weights i = 0) :
    state.norms largest ≤ norm (rationalize (integerCombination state.basis weights)) := by
  have dot := top_dot state valid weights largest aboveZero
  rw [valid.norm_eq largest] at dot
  have component := orthogonal_component_bound (rationalize (integerCombination state.basis weights))
    (state.orthogonal largest) (weights largest : Rat) dot
  rw [← valid.norm_eq largest] at component
  have square := mul_le_mul_of_nonneg_right (integer_square_ge_one _ alive) (le_of_lt (valid.positive largest))
  simp only [one_mul] at square
  exact le_trans square component

theorem nonzero_lattice_norm_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (vector : Fin n → Int) (member : vector ∈ lattice state.basis) (nonzero : vector ≠ 0) :
    ∃ index, state.norms index ≤ norm (rationalize vector) := by
  obtain ⟨weights, same⟩ := (lattice_coordinates state.basis vector).mp member
  have alive : integerCombination state.basis weights ≠ 0 := by rwa [same]
  obtain ⟨largest, largestAlive, aboveZero⟩ := largest_coordinate weights (nonzero_coordinates state.basis weights alive)
  exact ⟨largest, by simpa only [same] using top_norm_bound state valid weights largest largestAlive aboveZero⟩

end Cryptopals.LllIntegerCoordinates62
