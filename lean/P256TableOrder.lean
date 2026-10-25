import Mathlib.GroupTheory.OrderOfElement
import Mathlib.Tactic

set_option autoImplicit false

/-! The table adds P to exactly the positive even multiples 2 through 14.
Order fifteen suffices; order sixteen is not required. Infinite-order
groups are included and the identity input is handled separately. -/
namespace Cryptopals.P256TableOrder

variable {G : Type*} [AddGroup G]

def Wide (P : G) (width : Nat) : Prop := addOrderOf P = 0 ∨ width < addOrderOf P

theorem bounded_injective (P : G) (width : Nat) (wide : Wide P width)
    (m n : Nat) (leftBound : m ≤ width) (rightBound : n ≤ width) : m • P = n • P ↔ m = n := by
  rw [nsmul_inj_mod]
  rcases wide with infinite | finite
  · simp only [infinite, Nat.mod_zero]
  · rw [Nat.mod_eq_of_lt (lt_of_le_of_lt leftBound finite), Nat.mod_eq_of_lt (lt_of_le_of_lt rightBound finite)]

theorem bounded_nonzero (P : G) (width : Nat) (wide : Wide P width)
    (n : Nat) (positive : 0 < n) (within : n ≤ width) : n • P ≠ 0 := by
  intro zero
  have equal : n • P = 0 • P := by simpa only [zero_nsmul] using zero
  have impossible := (bounded_injective P width wide n 0 within (Nat.zero_le width)).1 equal
  omega

theorem bounded_separation_iff (P : G) (width : Nat) :
    (∀ m n : Nat, m ≤ width → n ≤ width → m • P = n • P → m = n) ↔ Wide P width := by
  constructor
  · intro separated
    by_cases infinite : addOrderOf P = 0
    · exact Or.inl infinite
    · apply Or.inr
      by_contra small
      have h := separated (addOrderOf P) 0 (by omega) (Nat.zero_le width)
        (by simp only [addOrderOf_nsmul_eq_zero, zero_nsmul])
      exact infinite h
  · intro wide m n hm hn same
    exact (bounded_injective P width wide m n hm hn).1 same

theorem nonzero_distinct_even (P : G) (wide : Wide P 14) (n : Nat)
    (lower : 2 ≤ n) (upper : n ≤ 14) : n • P ≠ 0 ∧ P ≠ 0 ∧ n • P ≠ P := by
  refine ⟨bounded_nonzero P 14 wide n (by omega) upper, ?_, ?_⟩
  · simpa only [one_nsmul] using bounded_nonzero P 14 wide 1 (by decide) (by decide)
  · intro same
    have equal : n • P = 1 • P := by simpa only [one_nsmul] using same
    have impossible := (bounded_injective P 14 wide n 1 upper (by decide)).1 equal
    omega

end Cryptopals.P256TableOrder
