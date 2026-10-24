import LllVectorQuality62
import Mathlib.LinearAlgebra.Dimension.Constructions

set_option autoImplicit false

/-! The row-i approximation bound against i+1 arbitrary independent
integer lattice competitors. A finite-dimensional rank argument forces a
competitor to have a nonzero coordinate at or beyond i. -/
namespace Cryptopals.LllIndependentCompetitors62

open LllReductionState62 LllGramSchmidtUpdates62 LllReducedPrefix62
open LllQualityNorms62 LllQualityRows62 LllIntegerCoordinates62 LllVectorQuality62
open IntegerLatticeRowOperations
open scoped BigOperators

def prefixMap {m n count : Nat} (basis : Fin m → Fin n → Int) (bounded : count ≤ m) :
    (Fin count → Rat) →ₗ[Rat] Vector n :=
  Fintype.linearCombination Rat (fun i : Fin count => rationalize (basis (i.castLE bounded)))

theorem prefix_coordinates {m n count : Nat} (basis : Fin m → Fin n → Int) (bounded : count ≤ m)
    (weights : Fin m → Int) (aboveZero : ∀ i, count ≤ i.val → weights i = 0) :
    prefixMap basis bounded (fun i => (weights (i.castLE bounded) : Rat)) = rationalize (integerCombination basis weights) := by
  rw [prefixMap, Fintype.linearCombination_apply, rationalize_combination]
  symm
  apply truncate_sum (fun i : Fin m => (weights i : Rat) • rationalize (basis i)) bounded
  intro i above
  rw [aboveZero i above, Int.cast_zero, zero_smul]

theorem independent_has_tail {m n count : Nat} (basis : Fin m → Fin n → Int) (bounded : count ≤ m)
    (weights : Fin (count + 1) → Fin m → Int)
    (independent : LinearIndependent Rat (fun j => rationalize (integerCombination basis (weights j)))) :
    ∃ j i, count ≤ i.val ∧ weights j i ≠ 0 := by
  classical
  by_contra absent
  have aboveZero : ∀ j i, count ≤ i.val → weights j i = 0 := by
    intro j i above
    by_contra alive
    exact absent ⟨j, i, above, alive⟩
  let coordinates : Fin (count + 1) → Fin count → Rat := fun j i => (weights j (i.castLE bounded) : Rat)
  have images : (prefixMap basis bounded) ∘ coordinates =
      (fun j => rationalize (integerCombination basis (weights j))) := by
    funext j
    exact prefix_coordinates basis bounded (weights j) (aboveZero j)
  have coordinateIndependent : LinearIndependent Rat coordinates :=
    LinearIndependent.of_comp (prefixMap basis bounded) (by rw [images]; exact independent)
  have rank := coordinateIndependent.fintype_card_le_finrank
  simp only [Fintype.card_fin, Module.finrank_fin_fun] at rank
  omega

theorem independent_combination_quality {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (row : Fin m) (weights : Fin (row.val + 1) → Fin m → Int)
    (independent : LinearIndependent Rat (fun j => rationalize (integerCombination state.basis (weights j)))) :
    ∃ j, norm (rationalize (state.basis row)) ≤ alpha ^ (m - 1) * norm (rationalize (integerCombination state.basis (weights j))) := by
  obtain ⟨j, index, after, alive⟩ := independent_has_tail state.basis (Nat.le_of_lt row.isLt) weights independent
  obtain ⟨largest, largestAlive, aboveZero⟩ := largest_coordinate (weights j) ⟨index, alive⟩
  have indexBound : index ≤ largest := by
    by_contra notLe
    exact alive (aboveZero index (lt_of_not_ge notLe))
  have rowBound : row ≤ largest := by change row.val ≤ largest.val; omega
  exact ⟨j, quality_below_support state valid reduced (weights j) largest row largestAlive aboveZero rowBound⟩

theorem independent_lattice_quality {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (row : Fin m) (vectors : Fin (row.val + 1) → Fin n → Int)
    (members : ∀ j, vectors j ∈ lattice state.basis)
    (independent : LinearIndependent Rat (fun j => rationalize (vectors j))) :
    ∃ j, norm (rationalize (state.basis row)) ≤ alpha ^ (m - 1) * norm (rationalize (vectors j)) := by
  classical
  let weights j := Classical.choose ((lattice_coordinates state.basis (vectors j)).mp (members j))
  have same j : integerCombination state.basis (weights j) = vectors j :=
    Classical.choose_spec ((lattice_coordinates state.basis (vectors j)).mp (members j))
  have combinations : (fun j => rationalize (integerCombination state.basis (weights j))) =
      (fun j => rationalize (vectors j)) := by funext j; rw [same]
  obtain ⟨j, bound⟩ := independent_combination_quality state valid reduced row weights (by rwa [combinations])
  exact ⟨j, by simpa only [same] using bound⟩

theorem independent_radius_quality {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state)
    (row : Fin m) (vectors : Fin (row.val + 1) → Fin n → Int)
    (members : ∀ j, vectors j ∈ lattice state.basis)
    (independent : LinearIndependent Rat (fun j => rationalize (vectors j))) (radius : Rat)
    (bounded : ∀ j, norm (rationalize (vectors j)) ≤ radius) :
    norm (rationalize (state.basis row)) ≤ alpha ^ (m - 1) * radius := by
  obtain ⟨j, approximation⟩ := independent_lattice_quality state valid reduced row vectors members independent
  exact le_trans approximation (mul_le_mul_of_nonneg_left (bounded j)
    (show (0 : Rat) ≤ alpha ^ (m - 1) from pow_nonneg (by norm_num [alpha]) _))

end Cryptopals.LllIndependentCompetitors62
