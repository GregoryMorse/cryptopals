import FiniteAffineSelection
import ConcreteDuplicateECDSA61Arithmetic
import PrattOrder

set_option autoImplicit false

/-! Instantiate finite affine selection in the published prime scalar field,
while leaving the vector space completely arbitrary. -/
namespace Cryptopals.ConcreteAffineSelection61

open ConcreteDuplicateECDSA61Arithmetic

instance : Fact order.Prime := ⟨PrattOrder.prime_29246302889428143187362802287225875743⟩

abbrev F := ZMod order

theorem chosen_admissible : FiniteAffineSelection.Admissible (u₁ : F) u₂ chosen := by decide +kernel

theorem first_selection_computed :
    FiniteAffineSelection.select (u₁ : F) u₂ [chosen, chosen + 1, chosen + 2] =
      (some (chosen : F), 1) := by
  rw [FiniteAffineSelection.select, BoundedSearchBudget.firstSomeCount, ite_eq_left chosen_admissible]

theorem three_candidate_completion :
    (FiniteAffineSelection.select (u₁ : F) u₂ [chosen, chosen + 1, chosen + 2]).1 ≠ none ∧
      (FiniteAffineSelection.select (u₁ : F) u₂ [chosen, chosen + 1, chosen + 2]).2 ≤ 3 := by
  apply FiniteAffineSelection.three_candidate_selection
  · exact Or.inl (by decide)
  · decide +kernel
  · decide +kernel
  · decide +kernel

variable {V : Type*} [AddCommGroup V] [Module F V]

theorem selected_generator_preserves_order (vector : V) :
    addOrderOf (FiniteAffineSelection.changedGenerator (u₁ : F) u₂ chosen vector) =
      addOrderOf vector :=
  FiniteAffineSelection.changed_generator_exact_order _ _ _ vector chosen_admissible.2

theorem selected_generator_reconstructs_vector (vector : V) :
    (u₁ : F) • FiniteAffineSelection.changedGenerator (u₁ : F) u₂ chosen vector +
      (u₂ : F) • ((chosen : F) •
        FiniteAffineSelection.changedGenerator (u₁ : F) u₂ chosen vector) = vector :=
  FiniteAffineSelection.reconstructs_vector _ _ _ vector chosen_admissible.2

end Cryptopals.ConcreteAffineSelection61
