import SEAElkiesRationalGuards59
import Mathlib.Algebra.MvPolynomial.PDeriv

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Compile the actual modular polynomial and its partial derivatives
at rational-expression arguments, including the dual eta/target-j input.
Sparse exponents are retained, and no inverse is introduced by evaluation. -/
namespace Cryptopals.SEAEtaRationalPolynomial59

open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59

variable {A R F : Type*} [CommRing A] [CommRing R] [Field F]

def power (a : Expr R) : ℕ → Expr R
  | 0 => 1
  | n+1 => power a n*a

theorem value_power (f : R →+* F) (a : Expr R) (n : ℕ) :
    value f (power a n) = value f a^n := by
  induction n with
  | zero => simp [power]
  | succ n ih => simp [power, ih, pow_succ]

theorem good_power (f : R →+* F) (a : Expr R) (n : ℕ) (good : Good f a) : Good f (power a n) := by
  induction n with
  | zero => simp [power]
  | succ n ih => simpa only [power, good_times] using And.intro ih good

def listSum : List (Expr R) → Expr R
  | [] => 0
  | a::tail => a+listSum tail

theorem value_list_sum (f : R →+* F) (terms : List (Expr R)) :
    value f (listSum terms) = (terms.map (value f)).sum := by
  induction terms with
  | nil => simp [listSum]
  | cons a tail ih => simp [listSum, ih]

theorem good_list_sum (f : R →+* F) (terms : List (Expr R))
    (good : ∀ e ∈ terms, Good f e) : Good f (listSum terms) := by
  induction terms with
  | nil => simp [listSum]
  | cons a tail ih =>
    exact (good_plus f _ _).mpr ⟨good a (by simp), ih (fun e he => good e (by simp [he]))⟩

noncomputable def polynomialAt (coefficients : A →+* R) (p : MvPolynomial (Fin 2) A)
    (x y : Expr R) : Expr R :=
  listSum (p.support.toList.map (fun m =>
    Expression.atom (coefficients (p.coeff m))*power x (m 0)*power y (m 1)))

theorem value_polynomial_at (coefficients : A →+* R) (f : R →+* F)
    (p : MvPolynomial (Fin 2) A) (x y : Expr R) :
    value f (polynomialAt coefficients p x y) =
      MvPolynomial.eval₂ (f.comp coefficients) (fun i => if i=0 then value f x else value f y) p := by
  classical
  unfold polynomialAt
  rw [value_list_sum, List.map_map]
  simp only [Function.comp_def, value_power, value]
  rw [Finset.sum_map_toList, MvPolynomial.eval₂_eq']
  apply Finset.sum_congr rfl
  intro m _
  simp only [Fin.prod_univ_two, ite_true, one_ne_zero, ite_false, RingHom.comp_apply]
  ring

theorem good_polynomial_at (coefficients : A →+* R) (f : R →+* F)
    (p : MvPolynomial (Fin 2) A) (x y : Expr R) (xGood : Good f x) (yGood : Good f y) :
    Good f (polynomialAt coefficients p x y) := by
  apply good_list_sum
  intro e member
  obtain ⟨m, _, rfl⟩ := List.mem_map.mp member
  exact (good_times f _ _).mpr ⟨(good_times f _ _).mpr
    ⟨good_atom f _, good_power f x _ xGood⟩, good_power f y _ yGood⟩

noncomputable def partialAt (coefficients : A →+* R) (p : MvPolynomial (Fin 2) A)
    (x y : Expr R) (dx dy : ℕ) : Expr R :=
  polynomialAt coefficients ((MvPolynomial.pderiv 0)^[dx] ((MvPolynomial.pderiv 1)^[dy] p)) x y

theorem value_partial_at (coefficients : A →+* R) (f : R →+* F)
    (p : MvPolynomial (Fin 2) A) (x y : Expr R) (dx dy : ℕ) :
    value f (partialAt coefficients p x y dx dy) =
      MvPolynomial.eval₂ (f.comp coefficients) (fun i => if i=0 then value f x else value f y)
        ((MvPolynomial.pderiv 0)^[dx] ((MvPolynomial.pderiv 1)^[dy] p)) :=
  value_polynomial_at coefficients f _ x y

theorem good_partial_at (coefficients : A →+* R) (f : R →+* F)
    (p : MvPolynomial (Fin 2) A) (x y : Expr R) (dx dy : ℕ)
    (xGood : Good f x) (yGood : Good f y) : Good f (partialAt coefficients p x y dx dy) :=
  good_polynomial_at coefficients f _ x y xGood yGood

end Cryptopals.SEAEtaRationalPolynomial59
