import GCM65SparseCoeff

/-! Recover each Moore coefficient from the zero polynomial. -/
namespace Cryptopals.GCMLengthExtension

open Polynomial

variable {K : Type*} [Field K] [CharP K 2]

omit [CharP K 2] in
theorem moorePolynomial_coeff (coefficients : Fin 17 → K)
    (j : Fin 17) :
    (moorePolynomial coefficients).coeff (2 ^ j.val) = coefficients j := by
  have exponent_injective :
      Function.Injective (fun i : Fin 17 => 2 ^ i.val) := by
    intro i k equal
    apply Fin.ext
    exact Nat.pow_right_injective (by omega : 2 ≤ 2) equal
  unfold moorePolynomial
  exact sparsePolynomial_coeff Finset.univ
    (fun i : Fin 17 => 2 ^ i.val) coefficients exponent_injective j
    (Finset.mem_univ j)

omit [CharP K 2] in
theorem moorePolynomial_zero_iff (coefficients : Fin 17 → K) :
    moorePolynomial coefficients = 0 ↔ ∀ i, coefficients i = 0 := by
  constructor
  · intro zero i
    have coefficient := moorePolynomial_coeff coefficients i
    rw [zero, coeff_zero] at coefficient
    exact coefficient.symm
  · intro all
    simp [moorePolynomial, all]

theorem mooreCoordinates_injective_on_basis
    (coefficients : Fin 17 → K) (basis : Fin 17 → K)
    (basisRoots : ∀ i, (moorePolynomial coefficients).eval (basis i) = 0)
    (independent : Function.Injective (binarySubsetSum basis)) :
    ∀ i, coefficients i = 0 := by
  exact (moorePolynomial_zero_iff coefficients).mp
    (moorePolynomial_zero_on_independent_basis coefficients basis
      basisRoots independent)

end Cryptopals.GCMLengthExtension
