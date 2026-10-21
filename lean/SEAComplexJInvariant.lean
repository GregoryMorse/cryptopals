import SEAComplexAllDiscriminant
import SEAComplexEtaQuotientCoordinates
import SEAEtaJAnalytic
import SEAEtaJModular
import Mathlib.Tactic

set_option autoImplicit false

/-! The normalized period invariants determine the actual algebraic
`j`-invariant of each quotient Weierstrass curve. This connects the curve
constructed from Weierstrass P with the analytic `j` used by the SEA source,
without assuming the still-open torus-to-curve bijection. -/
namespace Cryptopals.SEAComplexJInvariant

open Cryptopals.SEAComplexAllQuotientPeriods
open Cryptopals.SEAComplexQuotientPeriods
open Cryptopals.SEAComplexExceptionalScale
open Cryptopals.SEAComplexAllDiscriminant
open Cryptopals.SEAComplexWeierstrassCurve
open Cryptopals.SEAComplexLatticeEisensteinBase
open Cryptopals.SEAComplexExceptionalEisenstein
open Cryptopals.SEAComplexEtaQuotientCoordinates
open Cryptopals.SEAComplexPeriodPair

/-- The algebraic `j` expression dictated by any period pair with the exact
weight-four and weight-six modular normalization. -/
theorem normalized_raw_j (L : PeriodPair) (z : UpperHalfPlane)
    (c : ℂ) (hc : c ≠ 0)
    (g₂_normalized : L.g₂ = 12 * c ^ 2 * ModularForm.E₄ z)
    (g₃_normalized : L.g₃ = 8 * c ^ 3 * ModularForm.E₆ z) :
    (L.g₂ ^ 3 - 27 * L.g₃ ^ 2)⁻¹ * (12 * L.g₂) ^ 3 =
      SEAEtaJAnalytic.analyticJQuotient z := by
  have difference : ModularForm.E₄ z ^ 3 - ModularForm.E₆ z ^ 2 ≠ 0 := by
    have nonzero := ModularForm.discriminant_ne_zero z
    rw [ModularForm.discriminant_eq_E₄_cube_sub_E₆_sq] at nonzero
    exact fun zero => nonzero (by rw [zero]; norm_num)
  rw [g₂_normalized, g₃_normalized]
  have factor :
      (12 * c ^ 2 * ModularForm.E₄ z) ^ 3 -
        27 * (8 * c ^ 3 * ModularForm.E₆ z) ^ 2 =
          1728 * c ^ 6 *
            (ModularForm.E₄ z ^ 3 - ModularForm.E₆ z ^ 2) := by ring
  rw [factor]
  change (1728 * c ^ 6 *
      (ModularForm.E₄ z ^ 3 - ModularForm.E₆ z ^ 2))⁻¹ *
      (12 * (12 * c ^ 2 * ModularForm.E₄ z)) ^ 3 =
    (ModularForm.E₄ z ^ 3) /
      (ModularForm.eta (z : ℂ)) ^ 24
  rw [show (ModularForm.eta (z : ℂ)) ^ 24 =
      ModularForm.discriminant z by rfl,
    ModularForm.discriminant_eq_E₄_cube_sub_E₆_sq]
  field_simp [hc, difference]
  ring

instance quotientCurveIsElliptic (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    (quotientCurve τ ell index).IsElliptic :=
  quotientCurve_isElliptic τ ell index

theorem quotientCurve_c₄ (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    (quotientCurve τ ell index).c₄ =
      12 * (quotientPeriodPair τ ell index).g₂ := by
  simp only [WeierstrassCurve.c₄, WeierstrassCurve.b₂,
    WeierstrassCurve.b₄, quotientCurve]
  ring

theorem quotientCurve_j_of_normalization (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) (z : UpperHalfPlane) (c : ℂ)
    (hc : c ≠ 0)
    (g₂_normalized : (quotientPeriodPair τ ell index).g₂ =
      12 * c ^ 2 * ModularForm.E₄ z)
    (g₃_normalized : (quotientPeriodPair τ ell index).g₃ =
      8 * c ^ 3 * ModularForm.E₆ z) :
    (quotientCurve τ ell index).j =
      SEAEtaJAnalytic.analyticJQuotient z := by
  rw [WeierstrassCurve.j_eq (quotientCurve τ ell index),
    quotientCurve_c₄, quotientCurve_discriminant]
  exact normalized_raw_j (quotientPeriodPair τ ell index)
    z c hc g₂_normalized g₃_normalized

noncomputable def sourceCurve (τ : UpperHalfPlane) : WeierstrassCurve ℂ where
  a₁ := 0
  a₂ := 0
  a₃ := 0
  a₄ := -(basePeriodPair τ).g₂ / 4
  a₆ := -(basePeriodPair τ).g₃ / 4

theorem sourceCurve_discriminant (τ : UpperHalfPlane) :
    (sourceCurve τ).Δ =
      (basePeriodPair τ).g₂ ^ 3 - 27 * (basePeriodPair τ).g₃ ^ 2 := by
  simp only [sourceCurve, WeierstrassCurve.Δ, WeierstrassCurve.b₂,
    WeierstrassCurve.b₄, WeierstrassCurve.b₆,
    WeierstrassCurve.b₈]
  ring

theorem sourceCurve_c₄ (τ : UpperHalfPlane) :
    (sourceCurve τ).c₄ = 12 * (basePeriodPair τ).g₂ := by
  simp only [sourceCurve, WeierstrassCurve.c₄,
    WeierstrassCurve.b₂, WeierstrassCurve.b₄]
  ring

instance sourceCurveIsElliptic (τ : UpperHalfPlane) :
    (sourceCurve τ).IsElliptic := by
  constructor
  rw [sourceCurve_discriminant]
  apply isUnit_iff_ne_zero.mpr
  apply SEAComplexModularDiscriminantBridge.periodPair_discriminant_ne_zero_of_normalization
    (basePeriodPair τ) τ ((Real.pi : ℂ) ^ 2 / 3)
  · exact div_ne_zero (pow_ne_zero _ (by exact_mod_cast Real.pi_ne_zero))
      (by norm_num)
  · exact base_g₂_normalized τ
  · exact base_g₃_normalized τ

theorem sourceCurve_j (τ : UpperHalfPlane) :
    (sourceCurve τ).j = SEAEtaJAnalytic.analyticJQuotient τ := by
  rw [WeierstrassCurve.j_eq (sourceCurve τ),
    sourceCurve_c₄, sourceCurve_discriminant]
  exact normalized_raw_j (basePeriodPair τ) τ
    ((Real.pi : ℂ) ^ 2 / 3)
    (div_ne_zero (pow_ne_zero _ (by exact_mod_cast Real.pi_ne_zero))
      (by norm_num))
    (base_g₂_normalized τ) (base_g₃_normalized τ)

theorem ordinary_quotientCurve_j (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (r : Fin ell) :
    (quotientCurve τ ell (some r)).j =
      SEAEtaJAnalytic.analyticJQuotient
        (ordinaryParameter τ ell r) := by
  apply quotientCurve_j_of_normalization τ ell (some r)
    (ordinaryParameter τ ell r) ((Real.pi : ℂ) ^ 2 / 3)
  · exact div_ne_zero (pow_ne_zero _ (by exact_mod_cast Real.pi_ne_zero))
      (by norm_num)
  · simpa [quotientPeriodPair] using
      base_g₂_normalized (ordinaryParameter τ ell r)
  · simpa [quotientPeriodPair] using
      base_g₃_normalized (ordinaryParameter τ ell r)

theorem exceptional_quotientCurve_j (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)] :
    (quotientCurve τ ell none).j =
      SEAEtaJAnalytic.analyticJQuotient
        (scaledExceptionalParameter τ ell) := by
  apply quotientCurve_j_of_normalization τ ell none
    (scaledExceptionalParameter τ ell)
    ((ell : ℂ) ^ 2 * ((Real.pi : ℂ) ^ 2 / 3))
  · have ell_nonzero : (ell : ℂ) ≠ 0 := by
      exact_mod_cast (NeZero.ne ell)
    exact mul_ne_zero (pow_ne_zero _ ell_nonzero)
      (div_ne_zero (pow_ne_zero _ (by exact_mod_cast Real.pi_ne_zero))
        (by norm_num))
  · simpa [quotientPeriodPair] using exceptional_g₂_normalized τ ell
  · simpa [quotientPeriodPair] using exceptional_g₃_normalized τ ell

theorem frickeParameter_eq_S_scaled (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] :
    SEAComplexFrickePeriod.frickeParameter τ ell =
      ModularGroup.S • scaledExceptionalParameter τ ell := by
  apply UpperHalfPlane.ext
  rw [UpperHalfPlane.modular_S_smul]
  simp [SEAComplexFrickePeriod.frickeParameter,
    scaledExceptionalParameter, div_eq_mul_inv, inv_neg]

theorem exceptional_quotientCurve_j_at_eta_parameter
    (τ : UpperHalfPlane) (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] :
    (quotientCurve τ ell none).j =
      SEAEtaJAnalytic.analyticJQuotient
        (SEAComplexFrickePeriod.frickeParameter τ ell) := by
  rw [exceptional_quotientCurve_j,
    frickeParameter_eq_S_scaled]
  have invariant := congrFun
    (SEAEtaJModular.analytic_j_slash_zero ModularGroup.S)
    (scaledExceptionalParameter τ ell)
  rw [ModularForm.SL_slash_def] at invariant
  simpa using invariant.symm

/-- The target curve's actual algebraic `j` is evaluated at precisely the
same parameter as its eta conjugate in the proved SEA quotient norm. -/
theorem quotientCurve_j_at_eta_parameter (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    (quotientCurve τ ell index).j =
      SEAEtaJAnalytic.analyticJQuotient
        (quotientAnalyticParameter τ ell index) := by
  cases index with
  | none =>
      simpa [quotientAnalyticParameter] using
        exceptional_quotientCurve_j_at_eta_parameter τ ell
  | some r =>
      simpa [quotientAnalyticParameter] using
        ordinary_quotientCurve_j τ ell r

end Cryptopals.SEAComplexJInvariant
