import SchoofIntBridge

set_option autoImplicit false

/-! The Atkin hosts require a fiber array of length `ell + 2` whose last
coefficient is one. This file turns that literal guard into the polynomial
facts needed by the cached Frobenius and gcd proofs. -/
namespace Cryptopals.SEAAtkinFiberInput

open Polynomial SchoofTorsionRing SchoofIntBridge

/-- A low-first array with a literal unit leading cell denotes a monic
polynomial of exactly the expected degree. -/
theorem appended_unit_fiber (p : Nat) [Fact (Nat.Prime p)]
    (low : List Int) :
    let fiber := fromCoefficients (castCoefficients p (low ++ [1]))
    fiber.Monic ∧ fiber.natDegree = low.length ∧
      fromCoefficients (castCoefficients p low) = fiber.eraseLead := by
  let fiber := fromCoefficients (castCoefficients p (low ++ [1]))
  have certified := normalized_modulus_isMonicOfDegree p low 1 1 (by simp)
  have monic : fiber.Monic := by
    simpa [fiber, normalized_polynomial_is_scaled] using certified.monic
  have degree : fiber.natDegree = low.length := by
    simpa [fiber, normalized_polynomial_is_scaled] using certified.natDegree_eq
  have lowPolynomial :
      fromCoefficients (castCoefficients p low) = fiber.eraseLead := by
    have erase := fromCoefficients_take_eraseLead
      (castCoefficients p (low ++ [1])) low.length
      (by simp [castCoefficients_length]) degree
    simpa [fiber, ← castCoefficients_take] using erase
  exact ⟨monic, degree, lowPolynomial⟩

/-- The literal host guard yields the full input contract of the source
cache. In particular, the final cell is no longer an abstract monicity
premise, and the low cells really denote `eraseLead`. -/
theorem accepted_fiber_cells (p ell : Nat) [Fact (Nat.Prime p)]
    (cells : List Int)
    (length : cells.length = ell + 2)
    (last : cells.getLast? = some 1) :
    let low := cells.dropLast
    let fiber := fromCoefficients (castCoefficients p cells)
    cells = low ++ [1] ∧ fiber.Monic ∧
      fiber.natDegree = ell + 1 ∧ low.length = fiber.natDegree ∧
      fromCoefficients (castCoefficients p low) = fiber.eraseLead := by
  have nonempty : cells ≠ [] := by
    intro empty
    simp [empty] at length
  have lastGet : cells.getLast nonempty = 1 := by
    rw [List.getLast?_eq_some_getLast nonempty] at last
    exact Option.some.inj last
  have split : cells = cells.dropLast ++ [1] := by
    simpa only [lastGet] using
      (List.dropLast_append_getLast nonempty).symm
  have lowLength : cells.dropLast.length = ell + 1 := by
    have := congrArg List.length split
    simp only [List.length_append, List.length_singleton] at this
    omega
  have facts := appended_unit_fiber p cells.dropLast
  simp only [← split] at facts
  exact ⟨split, facts.1, by simpa [lowLength] using facts.2.1,
    by simpa [lowLength] using facts.2.1.symm, facts.2.2⟩

end Cryptopals.SEAAtkinFiberInput
