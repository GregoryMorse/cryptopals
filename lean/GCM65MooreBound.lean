import Mathlib.Algebra.Polynomial.Roots
import Mathlib.Algebra.Polynomial.BigOperators
import Mathlib.Algebra.CharP.Two
import Mathlib.Algebra.CharP.Lemmas
import Mathlib.Data.FinEnum

/-! Root-count obstruction behind the Challenge 65 affine matrix rank.
Seventeen independent binary trace-dual coordinates cannot all annihilate a
nonzero additive polynomial of degree at most 2^16. -/
namespace Cryptopals.GCMLengthExtension

open Polynomial

variable {K : Type*} [Field K] [CharP K 2]

def binarySubsetSum (basis : Fin 17 → K) (mask : Fin (2 ^ 17)) : K :=
  ∑ i : Fin 17, if mask.val.testBit i.val then basis i else 0

theorem additive_polynomial_zero_on_binary_span
    (p : K[X]) (basis : Fin 17 → K)
    (additive : ∀ x y : K, p.eval (x + y) = p.eval x + p.eval y)
    (basisRoots : ∀ i, p.eval (basis i) = 0) :
    ∀ mask : Fin (2 ^ 17), p.eval (binarySubsetSum basis mask) = 0 := by
  have zero : p.eval 0 = 0 := by
    have h := additive 0 0
    simpa [CharTwo.add_self_eq_zero] using h
  intro mask
  have each (i : Fin 17) :
      p.eval (if mask.val.testBit i.val then basis i else 0) = 0 := by
    split_ifs <;> simp [basisRoots, zero]
  have any (s : Finset (Fin 17)) :
      p.eval (∑ i ∈ s, if mask.val.testBit i.val then basis i else 0) = 0 := by
    induction s using Finset.induction_on with
    | empty => simp [zero]
    | @insert i rest absent ih =>
        simp only [Finset.sum_insert absent]
        rw [additive, each, ih, zero_add]
  exact any Finset.univ

theorem additive_polynomial_vanishes_on_independent_seventeen
    (p : K[X]) (basis : Fin 17 → K)
    (additive : ∀ x y : K, p.eval (x + y) = p.eval x + p.eval y)
    (basisRoots : ∀ i, p.eval (basis i) = 0)
    (independent : Function.Injective (binarySubsetSum basis))
    (degree : p.natDegree ≤ 2 ^ 16) : p = 0 := by
  apply Polynomial.eq_zero_of_natDegree_lt_card_of_eval_eq_zero
    p independent
  · exact additive_polynomial_zero_on_binary_span p basis additive basisRoots
  · simp only [Fintype.card_fin]
    omega

/-- The Frobenius-shifted Moore polynomial has exponents 1,2,...,2^16. -/
noncomputable def moorePolynomial (coefficients : Fin 17 → K) : K[X] :=
  ∑ i : Fin 17, monomial (2 ^ i.val) (coefficients i)

theorem moorePolynomial_additive (coefficients : Fin 17 → K)
    (x y : K) :
    (moorePolynomial coefficients).eval (x + y) =
      (moorePolynomial coefficients).eval x +
        (moorePolynomial coefficients).eval y := by
  simp only [moorePolynomial, eval_finsetSum, eval_monomial]
  rw [← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro i _
  rw [add_pow_char_pow x y 2 i.val]
  ring

omit [CharP K 2] in
theorem moorePolynomial_degree_le (coefficients : Fin 17 → K) :
    (moorePolynomial coefficients).natDegree ≤ 2 ^ 16 := by
  unfold moorePolynomial
  apply natDegree_sum_le_of_forall_le
  intro i _
  exact (natDegree_monomial_le (coefficients i)).trans
    (Nat.pow_le_pow_right (by omega) (by omega))

theorem moorePolynomial_zero_on_independent_basis
    (coefficients : Fin 17 → K) (basis : Fin 17 → K)
    (basisRoots : ∀ i, (moorePolynomial coefficients).eval (basis i) = 0)
    (independent : Function.Injective (binarySubsetSum basis)) :
    moorePolynomial coefficients = 0 := by
  apply additive_polynomial_vanishes_on_independent_seventeen
    (moorePolynomial coefficients) basis
  · exact moorePolynomial_additive coefficients
  · exact basisRoots
  · exact independent
  · exact moorePolynomial_degree_le coefficients

end Cryptopals.GCMLengthExtension
