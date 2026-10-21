import GCM65MooreBound

/-! Coefficient uniqueness for distinct monomial exponents, isolated from
the finite-field root-count proof to keep kernel reduction bounded. -/
namespace Cryptopals.GCMLengthExtension

open Polynomial

variable {K : Type*} [Field K]

theorem sparsePolynomial_coeff {I : Type*} [DecidableEq I]
    (s : Finset I) (exponent : I → Nat) (coefficient : I → K)
    (injective : Function.Injective exponent) (j : I) (member : j ∈ s) :
    (∑ i ∈ s, monomial (exponent i) (coefficient i) : K[X]).coeff
      (exponent j) = coefficient j := by
  rw [finsetSum_coeff]
  rw [Finset.sum_eq_single j]
  · simp
  · intro i _ different
    rw [coeff_monomial]
    have unequal : exponent i ≠ exponent j := by
      intro equal
      exact different (injective equal)
    simp [unequal]
  · intro absent
    exact (absent member).elim

end Cryptopals.GCMLengthExtension
