import LllSwapReconstruction62

set_option autoImplicit false

/-! Full adjacent-swap preservation for the source integer basis and
coefficient/norm tables. Orthogonal rows are mathematical witnesses; the
host only needs to store and update the integer rows, norms and used mu. -/
namespace Cryptopals.LllAdjacentSwap62

open LllGramSchmidtUpdates62 LllReductionState62 LllSwapReconstruction62

def combinedNorm {m n : Nat} (state : State m n) (left right : Fin m) : Rat :=
  state.norms right + state.mu right left * state.mu right left * state.norms left

def newCoefficient {m n : Nat} (state : State m n) (left right : Fin m) : Rat :=
  state.mu right left * state.norms left / combinedNorm state left right

def swap {m n : Nat} (state : State m n) (left right : Fin m) : State m n :=
  { basis := state.basis ∘ Equiv.swap left right
    orthogonal := swapVectors state.orthogonal left right (state.mu right left)
      (newCoefficient state left right)
    mu := swapMu state.mu left right (newCoefficient state left right)
    norms := fun i => if i = left then combinedNorm state left right
      else if i = right then state.norms right * state.norms left / combinedNorm state left right
      else state.norms i }

theorem combined_norm_positive {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) : 0 < combinedNorm state left right := by
  exact add_pos_of_pos_of_nonneg (valid.positive right)
    (mul_nonneg (mul_self_nonneg _) (le_of_lt (valid.positive left)))

theorem combined_norm_geometry {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) : combinedNorm state left right =
      combined (state.orthogonal left) (state.orthogonal right) (state.mu right left) := by
  simp only [combinedNorm, combined, valid.norm_eq]

theorem new_coefficient_geometry {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) : newCoefficient state left right =
      swapMu (state.orthogonal left) (state.orthogonal right) (state.mu right left) := by
  simp only [newCoefficient, combined_norm_geometry state valid, valid.norm_eq,
    LllGramSchmidtUpdates62.swapMu]

theorem vectors_dot_outside {m n : Nat} (vectors : Fin m → Vector n)
    (orthogonal : ∀ i j, i ≠ j → vectors i ⬝ᵥ vectors j = 0)
    (left right other index : Fin m) (oldMu newMu : Rat)
    (outsideLeft : other ≠ left) (outsideRight : other ≠ right) (different : index ≠ other) :
    swapVectors vectors left right oldMu newMu index ⬝ᵥ vectors other = 0 := by
  by_cases first : index = left
  · subst index
    simp only [swapVectors, ite_true, add_dotProduct, smul_dotProduct, smul_eq_mul,
      orthogonal right other outsideRight.symm, orthogonal left other outsideLeft.symm,
      mul_zero, add_zero]
  · by_cases second : index = right
    · subst index
      simp only [swapVectors, first, ite_false, ite_true, sub_dotProduct,
        add_dotProduct, smul_dotProduct, smul_eq_mul,
        orthogonal left other outsideLeft.symm, orthogonal right other outsideRight.symm,
        mul_zero, add_zero, sub_zero]
    · simpa only [swapVectors, first, second, ite_false] using orthogonal index other different

theorem swapped_pair_geometry {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (different : left ≠ right) :
    (swap state left right).orthogonal left =
        swapFirst (state.orthogonal left) (state.orthogonal right) (state.mu right left) ∧
      (swap state left right).orthogonal right =
        swapSecond (state.orthogonal left) (state.orthogonal right) (state.mu right left) := by
  constructor
  · simp only [swap, swapVectors, ite_true, swapFirst]
  · simp only [swap, swapVectors, different.symm, ite_false, ite_true,
      new_coefficient_geometry state valid, swapSecond, swapFirst]

theorem swap_orthogonal {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (different : left ≠ right) :
    ∀ i j, i ≠ j → (swap state left right).orthogonal i ⬝ᵥ
      (swap state left right).orthogonal j = 0 := by
  obtain ⟨firstGeometry, secondGeometry⟩ := swapped_pair_geometry state valid left right different
  have pair : (swap state left right).orthogonal right ⬝ᵥ
      (swap state left right).orthogonal left = 0 := by
    rw [firstGeometry, secondGeometry]
    exact LllGramSchmidtUpdates62.swap_orthogonal _ _ _ (valid.orthogonal left right different)
      (by rw [← combined_norm_geometry state valid]; exact ne_of_gt (combined_norm_positive state valid left right))
  intro i j unequal
  by_cases firstJ : j = left
  · subst j
    by_cases secondI : i = right
    · subst i; exact pair
    · have unchanged : (swap state left right).orthogonal i = state.orthogonal i := by
        simp only [swap, swapVectors, unequal, secondI, ite_false]
      rw [unchanged, dotProduct_comm]
      exact vectors_dot_outside _ valid.orthogonal left right i left _ _ unequal secondI unequal.symm
  · by_cases secondJ : j = right
    · subst j
      by_cases firstI : i = left
      · subst i; exact (dotProduct_comm _ _).trans pair
      · have unchanged : (swap state left right).orthogonal i = state.orthogonal i := by
          simp only [swap, swapVectors, firstI, unequal, ite_false]
        rw [unchanged, dotProduct_comm]
        exact vectors_dot_outside _ valid.orthogonal left right i right _ _ firstI unequal unequal.symm
    · have unchanged : (swap state left right).orthogonal j = state.orthogonal j := by
        simp only [swap, swapVectors, firstJ, secondJ, ite_false]
      rw [unchanged]
      exact vectors_dot_outside _ valid.orthogonal left right j i _ _ firstJ secondJ unequal

theorem swap_norms_positive {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) : ∀ i, 0 < (swap state left right).norms i := by
  intro i
  change 0 < if i = left then combinedNorm state left right else if i = right then
    state.norms right * state.norms left / combinedNorm state left right else state.norms i
  split
  · exact combined_norm_positive state valid left right
  · split
    · exact div_pos (mul_pos (valid.positive right) (valid.positive left))
        (combined_norm_positive state valid left right)
    · exact valid.positive i

theorem swap_norms_correct {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (different : left ≠ right) :
    ∀ i, (swap state left right).norms i = norm ((swap state left right).orthogonal i) := by
  obtain ⟨firstGeometry, secondGeometry⟩ := swapped_pair_geometry state valid left right different
  have orthogonal := valid.orthogonal left right different
  have nonzero : combined (state.orthogonal left) (state.orthogonal right)
      (state.mu right left) ≠ 0 := by
    rw [← combined_norm_geometry state valid]
    exact ne_of_gt (combined_norm_positive state valid left right)
  intro i
  by_cases first : i = left
  · subst i
    have normLeft : (swap state left right).norms left = combinedNorm state left right := by
      simp only [swap, ite_true]
    rw [normLeft, firstGeometry, swap_first_norm _ _ _ orthogonal, combined_norm_geometry state valid]
  · by_cases second : i = right
    · subst i
      have normRight : (swap state left right).norms right =
          state.norms right * state.norms left / combinedNorm state left right := by
        simp only [swap, different.symm, ite_false, ite_true]
      rw [normRight, secondGeometry, swap_second_norm _ _ _ orthogonal nonzero,
        combined_norm_geometry state valid, valid.norm_eq right, valid.norm_eq left]
      ring
    · simpa only [swap, swapVectors, first, second, ite_false] using valid.norm_eq i

theorem swap_reconstruction {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (adjacent : right.val = left.val + 1) (row : Fin m) :
    rationalize ((swap state left right).basis row) =
      combination (triangular (swap state left right).mu row) (swap state left right).orthogonal := by
  have different : left ≠ right := by intro same; have := congrArg Fin.val same; omega
  have weights : triangular (swapMu state.mu left right (newCoefficient state left right)) row =
      changeWeights (triangular state.mu (Equiv.swap left right row)) left right
        (state.mu right left) (newCoefficient state left right) := by
    funext column
    exact source_triangular_swap _ _ _ _ _ _ adjacent
  change rationalize (state.basis (Equiv.swap left right row)) =
    combination (triangular (swapMu state.mu left right (newCoefficient state left right)) row)
      (swapVectors state.orthogonal left right (state.mu right left) (newCoefficient state left right))
  rw [weights, swapped_combination _ _ _ _ _ _ different]
  exact valid.reconstruction _

theorem swap_preserves_valid {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (adjacent : right.val = left.val + 1) : Valid (swap state left right) := by
  have different : left ≠ right := by intro same; have := congrArg Fin.val same; omega
  exact ⟨swap_orthogonal state valid left right different, swap_norms_positive state valid left right,
    swap_norms_correct state valid left right different, swap_reconstruction state valid left right adjacent⟩

theorem swap_preserves_lattice {m n : Nat} (state : State m n) (left right : Fin m) :
    IntegerLatticeRowOperations.lattice (swap state left right).basis =
      IntegerLatticeRowOperations.lattice state.basis := by
  exact IntegerLatticeRowOperations.permutation_preserves_lattice _ (Equiv.swap left right)

theorem swap_preserves_independence {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (adjacent : right.val = left.val + 1) :
    LinearIndependent Rat (fun i => rationalize ((swap state left right).basis i)) := by
  exact rational_basis_independent _ (swap_preserves_valid state valid left right adjacent)

theorem swap_norm_product {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (different : left ≠ right) :
    (swap state left right).norms left * (swap state left right).norms right =
      state.norms left * state.norms right := by
  have nonzero : combinedNorm state left right ≠ 0 :=
    ne_of_gt (combined_norm_positive state valid left right)
  simp only [swap, ite_true, different.symm, ite_false]
  field_simp

end Cryptopals.LllAdjacentSwap62
