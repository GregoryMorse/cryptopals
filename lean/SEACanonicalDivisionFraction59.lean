import SEAExpressionPolynomial59
import SEAGuardedKernelPolynomial59
import SEAEtaLocalizedNorm59
import SEAEtaCanonicalModel59
import SchoofTorsionRing
import Mathlib.AlgebraicGeometry.EllipticCurve.DivisionPolynomial.Degree

set_option autoImplicit false
set_option maxHeartbeats 1500000

/-! A polynomial numerator and one common denominator for the canonical
curve's monic odd division polynomial. They depend on j alone, not on an
eta root, so they can occur on the coefficient side of a kernel resultant. -/
namespace Cryptopals.SEACanonicalDivisionFraction59

open Polynomial SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAExpressionPolynomial59 SEAGuardedKernelPolynomial59

abbrev JRing (ell : Nat) := Polynomial (Coefficients ell)

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

noncomputable def aExpression (ell : Nat) : Expr (JRing ell) :=
  -natural (R := JRing ell) 3*Expression.atom (Polynomial.X : JRing ell)/
    (Expression.atom (Polynomial.X : JRing ell)-natural (R := JRing ell) 1728)

noncomputable def bExpression (ell : Nat) : Expr (JRing ell) :=
  -natural (R := JRing ell) 2*Expression.atom (Polynomial.X : JRing ell)/
    (Expression.atom (Polynomial.X : JRing ell)-natural (R := JRing ell) 1728)

noncomputable def universalCurve : WeierstrassCurve (MvPolynomial (Fin 2) Int) :=
  SchoofTorsionRing.shortCurve (MvPolynomial.X 0) (MvPolynomial.X 1)

noncomputable def coefficientExpression (ell k : Nat) : Expr (JRing ell) :=
  polynomialExpression (Int.castRingHom (JRing ell)) ((universalCurve.preΨ (ell : Int)).coeff k)
    (fun i => if i=0 then aExpression ell else bExpression ell) / natural ell

def divisionDegree (ell : Nat) : Nat := (ell^2-1)/2

noncomputable def divisionNumerator (ell : Nat) : Polynomial (JRing ell) :=
  clearedPolynomial (divisionDegree ell) (fun i => coefficientExpression ell i.val)

noncomputable def divisionDenominator (ell : Nat) : JRing ell :=
  commonDenominator (divisionDegree ell) (fun i => coefficientExpression ell i.val)

theorem expression_values {F : Type*} [Field F] (ell : Nat) (f : JRing ell →+* F) :
    value f (aExpression ell) = canonicalA (f Polynomial.X) ∧
      value f (bExpression ell) = canonicalB (f Polynomial.X) := by
  constructor
  · simp only [aExpression,value_div,value_sub,value_natural,Nat.cast_ofNat,value,canonicalA]
  · simp only [bExpression,value_div,value_sub,value_natural,Nat.cast_ofNat,value,canonicalB]

theorem coefficient_expression_value {F : Type*} [Field F]
    (ell k : Nat) (f : JRing ell →+* F) :
    value f (coefficientExpression ell k) =
      (((SchoofTorsionRing.shortCurve (canonicalA (f Polynomial.X)) (canonicalB (f Polynomial.X))).preΨ
        (ell : Int))*Polynomial.C (ell : F)⁻¹).coeff k := by
  let h : MvPolynomial (Fin 2) Int →+* F := MvPolynomial.eval₂Hom (Int.castRingHom F)
    (fun i => if i=0 then canonicalA (f Polynomial.X) else canonicalB (f Polynomial.X))
  have curveMap : universalCurve.map h =
      SchoofTorsionRing.shortCurve (canonicalA (f Polynomial.X)) (canonicalB (f Polynomial.X)) := by
    ext <;> simp [universalCurve,h,SchoofTorsionRing.shortCurve,WeierstrassCurve.map]
  have arguments : (fun i : Fin 2 => value f (if i=0 then aExpression ell else bExpression ell)) =
      (fun i : Fin 2 => if i=0 then canonicalA (f Polynomial.X) else canonicalB (f Polynomial.X)) := by
    funext i
    split_ifs <;> simp only [expression_values]
  have scalars : f.comp (Int.castRingHom (JRing ell)) = Int.castRingHom F := by ext n; simp
  rw [coefficientExpression,value_div,value_natural,value_polynomial_expression,scalars,arguments]
  change h ((universalCurve.preΨ (ell : Int)).coeff k) / (ell : F) = _
  rw [← Polynomial.coeff_map,← WeierstrassCurve.map_preΨ,curveMap,Polynomial.coeff_mul_C,div_eq_mul_inv]

theorem coefficient_expression_good {F : Type*} [Field F]
    (ell k : Nat) (f : JRing ell →+* F)
    (ordinary : f Polynomial.X-1728 ≠ 0) (ellNZ : (ell : F) ≠ 0) :
    Good f (coefficientExpression ell k) := by
  have goodA : Good f (aExpression ell) := by
    simpa only [aExpression,good_divide,good_times,good_negative,good_natural,good_atom,
      good_minus,true_and,value_sub,value_natural,Nat.cast_ofNat,value] using ordinary
  have goodB : Good f (bExpression ell) := by
    simpa only [bExpression,good_divide,good_times,good_negative,good_natural,good_atom,
      good_minus,true_and,value_sub,value_natural,Nat.cast_ofNat,value] using ordinary
  apply (good_divide f _ _).mpr
  refine ⟨good_polynomial_expression _ _ _ _ ?_,good_natural f ell,?_⟩
  · intro i
    split_ifs <;> assumption
  · simpa only [value_natural] using ellNZ

theorem normalized_division_shape {F : Type*} [Field F]
    (a b : F) (ell : Nat) (odd : ell%2=1) (ellNZ : (ell : F) ≠ 0) :
    let P := (SchoofTorsionRing.shortCurve a b).preΨ (ell : Int)*Polynomial.C (ell : F)⁻¹
    P.Monic ∧ P.natDegree=divisionDegree ell := by
  let W := SchoofTorsionRing.shortCurve a b
  have castNZ : ((ell : Int) : F) ≠ 0 := by exact_mod_cast ellNZ
  have oddInt : ¬ Even (ell : Int) := by rintro ⟨n,equal⟩; omega
  constructor
  · apply Polynomial.monic_mul_C_of_leadingCoeff_mul_eq_one
    rw [W.leadingCoeff_preΨ castNZ,ite_eq_right oddInt]
    simpa only [Int.cast_natCast] using mul_inv_cancel₀ ellNZ
  · rw [Polynomial.natDegree_mul_C (inv_ne_zero ellNZ),W.natDegree_preΨ castNZ]
    simp only [oddInt,ite_false,Int.natAbs_natCast,divisionDegree]

theorem division_numerator_specializes {F : Type*} [Field F]
    (ell : Nat) (f : JRing ell →+* F) (odd : ell%2=1)
    (ordinary : f Polynomial.X-1728 ≠ 0) (ellNZ : (ell : F) ≠ 0) :
    (divisionNumerator ell).map f = C (f (divisionDenominator ell)) *
      ((SchoofTorsionRing.shortCurve (canonicalA (f Polynomial.X)) (canonicalB (f Polynomial.X))).preΨ
        (ell : Int)*Polynomial.C (ell : F)⁻¹) := by
  let P := (SchoofTorsionRing.shortCurve (canonicalA (f Polynomial.X)) (canonicalB (f Polynomial.X))).preΨ
    (ell : Int)*Polynomial.C (ell : F)⁻¹
  have cells : (fun i : Fin (divisionDegree ell) => value f (coefficientExpression ell i.val)) =
      (fun i : Fin (divisionDegree ell) => P.coeff i.val) :=
    funext (fun i => coefficient_expression_value ell i.val f)
  rw [divisionNumerator,cleared_polynomial_map f _ _
    (fun i => coefficient_expression_good ell i.val f ordinary ellNZ),cells]
  obtain ⟨monic,degree⟩ := normalized_division_shape (canonicalA (f Polynomial.X)) (canonicalB (f Polynomial.X)) ell odd ellNZ
  rw [monic_polynomial_of_coefficients P _ monic degree]
  rfl

theorem division_denominator_nonzero {F : Type*} [Field F]
    (ell : Nat) (f : JRing ell →+* F)
    (ordinary : f Polynomial.X-1728 ≠ 0) (ellNZ : (ell : F) ≠ 0) : f (divisionDenominator ell) ≠ 0 := by
  classical
  simp only [divisionDenominator,commonDenominator,map_prod,Finset.prod_ne_zero_iff]
  intro i _
  exact denominator_nonzero f _ (coefficient_expression_good ell i.val f ordinary ellNZ)

end Cryptopals.SEACanonicalDivisionFraction59
