import GCM65RankObstruction
import GCM65MooreInjective
import Mathlib.Data.Fin.VecNotation

/-! The complete abstract 2,176-by-2,176 rank argument for Challenge 65.
The input basis has 128 elements, and the output uses the first seventeen
power-basis coordinates. If every such matrix entry is zero, the 17-term
additive polynomial is zero and all 17 field coefficients are zero.
Identifying each literal host matrix column with this model is separate. -/
namespace Cryptopals.GCMLengthExtension

open Cryptopals.GF128Rabin
open Module

set_option maxRecDepth 10000

private local instance : CharP GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

private def index17 (i : Fin 17) :
    Fin GF128Polynomial.modulus.natDegree :=
  ⟨i.val, by rw [GF128Polynomial.modulus_natDegree]; omega⟩

private theorem index17_injective : Function.Injective index17 := by
  intro i j equal
  have values : i.val = j.val :=
    congrArg (fun value : Fin GF128Polynomial.modulus.natDegree =>
      value.val) equal
  exact Fin.ext values

noncomputable def firstSeventeenCoordinates :
    GCMField →ₗ[ZMod 2] (Fin 17 → ZMod 2) where
  toFun value := fun i => fieldBasis.coord (index17 i) value
  map_add' left right := by
    funext i
    exact map_add (fieldBasis.coord (index17 i)) left right
  map_smul' scalar value := by
    funext i
    exact map_smul (fieldBasis.coord (index17 i)) scalar value

theorem firstSeventeenCoordinates_surjective :
    Function.Surjective firstSeventeenCoordinates := by
  intro output
  refine ⟨∑ i : Fin 17, output i • fieldBasis (index17 i), ?_⟩
  funext j
  simp only [firstSeventeenCoordinates, LinearMap.coe_mk, AddHom.coe_mk,
    map_sum, map_smul, Basis.coord_apply]
  simp [Finsupp.single_apply, index17_injective.eq_iff]

noncomputable def mooreLinear (coefficients : Fin 17 → GCMField) :
    GCMField →ₗ[ZMod 2] GCMField where
  toFun x := (moorePolynomial coefficients).eval x
  map_add' x y := moorePolynomial_additive coefficients x y
  map_smul' scalar x := by
    have zeroEval : (moorePolynomial coefficients).eval 0 = 0 := by
      have h := moorePolynomial_additive coefficients 0 0
      simpa only [zero_add, CharTwo.add_self_eq_zero] using h
    have cases : scalar = 0 ∨ scalar = 1 := by
      fin_cases scalar
      · exact Or.inl rfl
      · exact Or.inr rfl
    rcases cases with rfl | rfl
    · simpa only [RingHom.id_apply, zero_smul] using zeroEval
    · simp only [RingHom.id_apply, one_smul]

theorem moore_coefficients_zero_of_coordinate_collapse
    (coefficients : Fin 17 → GCMField)
    (collapsed : ∀ x,
      firstSeventeenCoordinates
        ((moorePolynomial coefficients).eval x) = 0) :
    ∀ i, coefficients i = 0 := by
  have zeroPolynomial := polynomial_zero_of_seventeen_coordinate_collapse
    (moorePolynomial coefficients) (mooreLinear coefficients)
    firstSeventeenCoordinates (by intro x; rfl)
    (moorePolynomial_degree_le coefficients)
    firstSeventeenCoordinates_surjective collapsed
  exact (moorePolynomial_zero_iff coefficients).mp zeroPolynomial

/-- This is the kernel statement of the abstract 17×128 by 17×128 binary
matrix: test each input power-basis vector and every selected output bit. -/
theorem moore_coefficients_zero_of_basis_matrix
    (coefficients : Fin 17 → GCMField)
    (zeroEntries : ∀ j : Fin GF128Polynomial.modulus.natDegree,
      firstSeventeenCoordinates
        ((moorePolynomial coefficients).eval (fieldBasis j)) = 0) :
    ∀ i, coefficients i = 0 := by
  have zeroMap :
      firstSeventeenCoordinates.comp (mooreLinear coefficients) = 0 := by
    apply fieldBasis.ext
    intro j
    simpa [LinearMap.comp_apply, mooreLinear] using zeroEntries j
  apply moore_coefficients_zero_of_coordinate_collapse coefficients
  intro x
  have h := congrArg (fun map : GCMField →ₗ[ZMod 2]
    (Fin 17 → ZMod 2) => map x) zeroMap
  simpa [LinearMap.comp_apply, mooreLinear] using h

private local instance : Finite GCMField :=
  Finite.of_injective fieldBasis.repr fieldBasis.repr.injective

theorem fieldSquare_surjective :
    Function.Surjective (fun x : GCMField => x ^ 2) :=
  Finite.injective_iff_surjective.mp CharTwo.sq_injective

noncomputable def fieldSquareLinear :
    GCMField →ₗ[ZMod 2] GCMField where
  toFun x := x ^ 2
  map_add' x y := by
    exact CharTwo.add_sq x y
  map_smul' scalar x := by
    have cases : scalar = 0 ∨ scalar = 1 := by
      fin_cases scalar
      · exact Or.inl rfl
      · exact Or.inr rfl
    rcases cases with rfl | rfl
    · simp only [RingHom.id_apply, zero_smul, zero_pow (by decide : 2 ≠ 0)]
    · simp only [RingHom.id_apply, one_smul]

/-- The exact exponent shift used by the Python and C# column builders:
their powers 2¹ through 2¹⁷ are the unshifted Moore polynomial evaluated
after squaring the input. -/
theorem sourcePowers_eq_moore_square
    (coefficients : Fin 17 → GCMField) (x : GCMField) :
    (∑ i : Fin 17, coefficients i * x ^ (2 ^ (i.val + 1))) =
      (moorePolynomial coefficients).eval (x ^ 2) := by
  simp only [moorePolynomial, Polynomial.eval_finsetSum,
    Polynomial.eval_monomial]
  apply Finset.sum_congr rfl
  intro i _
  congr 1
  rw [pow_succ, pow_mul]
  calc
    (x ^ (2 ^ i.val)) ^ 2 = x ^ ((2 ^ i.val) * 2) := by rw [pow_mul]
    _ = x ^ (2 * (2 ^ i.val)) := by rw [Nat.mul_comm]
    _ = (x ^ 2) ^ (2 ^ i.val) := by rw [pow_mul]

/-- Full abstract rank for the source's actual powers, before identifying
the hosts' packed 128-bit columns with this field model. -/
theorem moore_coefficients_zero_of_shifted_basis_matrix
    (coefficients : Fin 17 → GCMField)
    (zeroEntries : ∀ j : Fin GF128Polynomial.modulus.natDegree,
      firstSeventeenCoordinates
        (∑ i : Fin 17, coefficients i *
          (fieldBasis j) ^ (2 ^ (i.val + 1))) = 0) :
    ∀ i, coefficients i = 0 := by
  have zeroMap :
      firstSeventeenCoordinates.comp
        ((mooreLinear coefficients).comp fieldSquareLinear) = 0 := by
    apply fieldBasis.ext
    intro j
    simpa [LinearMap.comp_apply, mooreLinear, fieldSquareLinear,
      sourcePowers_eq_moore_square] using zeroEntries j
  apply moore_coefficients_zero_of_coordinate_collapse coefficients
  intro y
  obtain ⟨x, rfl⟩ := fieldSquare_surjective y
  have h := congrArg (fun map : GCMField →ₗ[ZMod 2]
    (Fin 17 → ZMod 2) => map x) zeroMap
  simpa [LinearMap.comp_apply, mooreLinear, fieldSquareLinear] using h

end Cryptopals.GCMLengthExtension
