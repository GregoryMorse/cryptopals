import Mathlib.Data.Finset.Prod
import Mathlib.Data.Fintype.Prod

set_option autoImplicit false
set_option Elab.async false

/-! Failure counts on a uniform product of two finite sample spaces. -/
namespace Cryptopals.FiniteProductFailures

variable {A B : Type*} [Fintype A] [Fintype B] [DecidableEq A] [DecidableEq B]

def either (left : Finset A) (right : Finset B) : Finset (A × B) :=
  Finset.univ.filter (fun pair => pair.1 ∈ left ∨ pair.2 ∈ right)

theorem mem_either (left : Finset A) (right : Finset B) (pair : A × B) :
    pair ∈ either left right ↔ pair.1 ∈ left ∨ pair.2 ∈ right := by
  simp [either]

private theorem partition (left : Finset A) (right : Finset B) :
    either left right =
      left.product (Finset.univ : Finset B) ∪ (Finset.univ \ left).product right := by
  ext pair
  rw [mem_either, Finset.mem_union]
  constructor
  · intro failed
    by_cases first : pair.1 ∈ left
    · exact Or.inl (Finset.mem_product.mpr ⟨first, Finset.mem_univ _⟩)
    · exact Or.inr (Finset.mem_product.mpr
        ⟨Finset.mem_sdiff.mpr ⟨Finset.mem_univ _, first⟩, failed.resolve_left first⟩)
  · rintro (first | second)
    · exact Or.inl (Finset.mem_product.mp first).1
    · exact Or.inr (Finset.mem_product.mp second).2

omit [DecidableEq B] in
private theorem pieces_disjoint (left : Finset A) (right : Finset B) :
    Disjoint (left.product (Finset.univ : Finset B)) ((Finset.univ \ left).product right) := by
  apply Finset.disjoint_left.mpr
  intro pair inLeft inRight
  exact (Finset.mem_sdiff.mp (Finset.mem_product.mp inRight).1).2 (Finset.mem_product.mp inLeft).1

omit [Fintype A] [Fintype B] [DecidableEq A] [DecidableEq B] in
private theorem product_card (left : Finset A) (right : Finset B) :
    (left.product right).card = left.card * right.card :=
  Finset.card_product _ _

theorem card_either (left : Finset A) (right : Finset B) :
    (either left right).card =
      left.card * Fintype.card B + (Fintype.card A - left.card) * right.card := by
  rw [partition, Finset.card_union_of_disjoint (pieces_disjoint left right),
    product_card, product_card, Finset.card_sdiff_of_subset (Finset.subset_univ left), Finset.card_univ]
  simp

theorem bound_from_halves (left : Finset A) (right : Finset B) (bits : Nat)
    (leftBound : left.card * 2 ^ (bits + 1) ≤ Fintype.card A)
    (rightBound : right.card * 2 ^ (bits + 1) ≤ Fintype.card B) :
    (either left right).card * 2 ^ bits ≤ Fintype.card (A × B) := by
  rw [card_either, Fintype.card_prod]
  have first := Nat.mul_le_mul_right (Fintype.card B) leftBound
  have second := Nat.mul_le_mul (Nat.sub_le (Fintype.card A) left.card) rightBound
  have twice :
      2 * ((left.card * Fintype.card B + (Fintype.card A - left.card) * right.card) * 2 ^ bits) ≤
        2 * (Fintype.card A * Fintype.card B) := calc
    _ = (left.card * 2 ^ (bits + 1)) * Fintype.card B +
          (Fintype.card A - left.card) * (right.card * 2 ^ (bits + 1)) := by
        simp only [pow_succ, Nat.add_mul, Nat.mul_add]
        ac_rfl
    _ ≤ _ := Nat.add_le_add first second
    _ = _ := (Nat.two_mul _).symm
  exact Nat.le_of_mul_le_mul_left twice (by decide)

end Cryptopals.FiniteProductFailures
