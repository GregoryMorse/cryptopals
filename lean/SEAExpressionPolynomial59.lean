import SEAEtaRationalPolynomial59

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! Compile finite-variable integer polynomial identities into the same
guarded rational syntax as the native kernel. Polynomial evaluation adds
no inverse guards beyond those of its supplied arguments. -/
namespace Cryptopals.SEAExpressionPolynomial59

open SEAEtaRationalExpression59 SEAElkiesRationalKernel59
open SEAElkiesRationalGuards59 SEAEtaRationalPolynomial59

variable {A R F I : Type*} [CommRing A] [CommRing R] [Field F]

def listProduct : List (Expr R) → Expr R
  | [] => 1
  | a::tail => a*listProduct tail

theorem value_list_product (f : R →+* F) (items : List (Expr R)) :
    value f (listProduct items)=(items.map (value f)).prod := by
  induction items with
  | nil => simp [listProduct]
  | cons a tail ih => simp [listProduct, ih]

theorem good_list_product (f : R →+* F) (items : List (Expr R))
    (good : ∀ a∈items, Good f a) : Good f (listProduct items) := by
  induction items with
  | nil => simp [listProduct]
  | cons a tail ih =>
    exact (good_times f _ _).mpr ⟨good a (by simp), ih (fun e he => good e (by simp [he]))⟩

theorem good_list_sum_iff (f : R →+* F) (items : List (Expr R)) :
    Good f (listSum items) ↔ ∀ a∈items, Good f a := by
  induction items with
  | nil => simp [listSum]
  | cons a tail ih => simp [listSum, good_plus, ih]

variable [Fintype I]

noncomputable def polynomialExpression (coefficients : A →+* R)
    (P : MvPolynomial I A) (args : I → Expr R) : Expr R :=
  listSum (P.support.toList.map fun m =>
    Expression.atom (coefficients (P.coeff m))*
      listProduct (Finset.univ.toList.map fun i => power (args i) (m i)))

theorem value_polynomial_expression (coefficients : A →+* R) (f : R →+* F)
    (P : MvPolynomial I A) (args : I → Expr R) :
    value f (polynomialExpression coefficients P args)=
      MvPolynomial.eval₂ (f.comp coefficients) (fun i => value f (args i)) P := by
  classical
  unfold polynomialExpression
  rw [value_list_sum, List.map_map]
  simp only [Function.comp_def, value, value_list_product, List.map_map, value_power]
  simp only [Finset.prod_map_toList]
  rw [Finset.sum_map_toList, MvPolynomial.eval₂_eq']
  rfl

theorem good_polynomial_expression (coefficients : A →+* R) (f : R →+* F)
    (P : MvPolynomial I A) (args : I → Expr R)
    (good : ∀ i, Good f (args i)) : Good f (polynomialExpression coefficients P args) := by
  apply good_list_sum
  intro item member
  obtain ⟨m, _, rfl⟩ := List.mem_map.mp member
  apply (good_times f _ _).mpr
  refine ⟨good_atom f _, good_list_product f _ ?_⟩
  intro item member
  obtain ⟨i, _, rfl⟩ := List.mem_map.mp member
  exact good_power f _ _ (good i)

end Cryptopals.SEAExpressionPolynomial59
