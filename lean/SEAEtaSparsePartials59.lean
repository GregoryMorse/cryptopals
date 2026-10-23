import SEAEtaPartialCalculus59

set_option autoImplicit false

/-! The sparse low-first monomial partial evaluator used by both hosts.
The actual exponents are retained even when intervening rows are zero. -/
namespace Cryptopals.SEAEtaSparsePartials59

open MvPolynomial

variable {R : Type*} [CommRing R]

noncomputable def term (c : R) (i j : Nat) : MvPolynomial (Fin 2) R :=
  C c * X 0 ^ i * X 1 ^ j

theorem term_x_partial (c : R) (i j : Nat) :
    pderiv 0 (term c i j) = term (c * i) (i - 1) j := by
  simp [term]
  ring

theorem term_y_partial (c : R) (i j : Nat) :
    pderiv 1 (term c i j) = term (c * j) i (j - 1) := by
  simp [term]
  ring

noncomputable def sparseRelation (cells : Finset (Nat × Nat)) (coeff : Nat → Nat → R) :
    MvPolynomial (Fin 2) R :=
  ∑ ij ∈ cells, term (coeff ij.1 ij.2) ij.1 ij.2

noncomputable def evalAt (P : MvPolynomial (Fin 2) R) (x y : R) : R :=
  MvPolynomial.eval (fun i => if i = 0 then x else y) P

theorem term_value (c : R) (i j : Nat) (x y : R) :
    evalAt (term c i j) x y = c * x ^ i * y ^ j := by
  simp [evalAt, term]

theorem sparse_first_partials (cells : Finset (Nat × Nat))
    (coeff : Nat → Nat → R) (x y : R) :
    evalAt (pderiv 0 (sparseRelation cells coeff)) x y =
        ∑ ij ∈ cells, coeff ij.1 ij.2 * (ij.1 : R) * x ^ (ij.1 - 1) * y ^ ij.2 ∧
      evalAt (pderiv 1 (sparseRelation cells coeff)) x y =
        ∑ ij ∈ cells, coeff ij.1 ij.2 * (ij.2 : R) * x ^ ij.1 * y ^ (ij.2 - 1) := by
  constructor <;> simp [sparseRelation, evalAt, term] <;>
    apply Finset.sum_congr rfl <;> intro ij _ <;> ring

theorem sparse_second_partials (cells : Finset (Nat × Nat))
    (coeff : Nat → Nat → R) (x y : R) :
    evalAt (pderiv 0 (pderiv 0 (sparseRelation cells coeff))) x y =
        ∑ ij ∈ cells, coeff ij.1 ij.2 * (ij.1 : R) * (ij.1 - 1 : Nat) *
          x ^ (ij.1 - 2) * y ^ ij.2 ∧
      evalAt (pderiv 0 (pderiv 1 (sparseRelation cells coeff))) x y =
        ∑ ij ∈ cells, coeff ij.1 ij.2 * (ij.1 : R) * (ij.2 : R) *
          x ^ (ij.1 - 1) * y ^ (ij.2 - 1) ∧
      evalAt (pderiv 1 (pderiv 1 (sparseRelation cells coeff))) x y =
        ∑ ij ∈ cells, coeff ij.1 ij.2 * (ij.2 : R) * (ij.2 - 1 : Nat) *
          x ^ ij.1 * y ^ (ij.2 - 2) := by
  simp only [sparseRelation, map_sum, term_x_partial, term_y_partial,
    show ∀ n : Nat, n - 1 - 1 = n - 2 by omega]
  simp only [evalAt, map_sum, term, map_mul, map_pow, eval_C, eval_X,
    ↓reduceIte, one_ne_zero]
  constructor
  · trivial
  constructor
  · apply Finset.sum_congr rfl
    intro ij _
    ring
  · trivial

end Cryptopals.SEAEtaSparsePartials59
