import SEAComplexExceptionalCurveScale
import SEAEtaCongruenceBridge
import SEAEtaAnalyticNorm

set_option autoImplicit false

/-! The source-selected eta power is the discriminant ratio of the
actual normalized source and cyclic quotient curves. Both ordinary and
Fricke branches are included, with the exact exceptional ell^12 factor.
This is a characteristic-zero identity, not a finite-field reduction theorem. -/
namespace Cryptopals.SEAEtaActualDiscriminant59

open Polynomial ModularForm
open SEAComplexJInvariant SEAComplexWeierstrassCurve
open SEAComplexLatticeEisensteinBase SEAComplexPeriodPair
open SEAComplexAllQuotientPeriods SEAComplexQuotientPeriods
open SEAComplexExceptionalScale SEAComplexExceptionalCurveScale
open SEAComplexExceptionalPeriodEquality
open SEAEtaCongruenceBridge

theorem source_eta_power (ell : Nat) (z : ℂ) :
    (SEAEtaFricke.analyticEtaQuotient z ell (SEAEtaParameters.sourceS ell)) ^
        modulus ell =
      ModularForm.eta z ^ 24 / ModularForm.eta ((ell : ℂ) * z) ^ 24 := by
  rw [SEAEtaFricke.analyticEtaQuotient, ← pow_mul]
  have exponent : 2 * SEAEtaParameters.sourceS ell * modulus ell = 24 := by
    rw [mul_assoc, source_s_mul_modulus]
    norm_num
  rw [exponent, div_pow]

theorem eta_twentyfour_nat_shift (z : ℂ) (r : Nat) :
    ModularForm.eta (z + r) ^ 24 = ModularForm.eta z ^ 24 := by
  rw [SEAEtaTranslation.eta_nat_shift, mul_pow, ← Complex.exp_nat_mul]
  have exponent : (24 : ℂ) * (2 * Real.pi * Complex.I * r / 24) =
      (r : ℂ) * (2 * Real.pi * Complex.I) := by ring
  norm_num only [Nat.cast_ofNat]
  rw [exponent, Complex.exp_nat_mul, Complex.exp_two_pi_mul_I]
  simp

theorem source_curve_discriminant (z : UpperHalfPlane) :
    (sourceCurve z).Δ = (2 * (Real.pi : ℂ)) ^ 12 * ModularForm.discriminant z := by
  rw [SEAComplexJInvariant.sourceCurve_discriminant,
    base_g₂_normalized, base_g₃_normalized,
    ModularForm.discriminant_eq_E₄_cube_sub_E₆_sq]
  ring

theorem source_discriminant_ratio (source target : UpperHalfPlane) :
    (sourceCurve target).Δ / (sourceCurve source).Δ =
      ModularForm.discriminant target / ModularForm.discriminant source := by
  rw [source_curve_discriminant, source_curve_discriminant]
  have scale : (2 * (Real.pi : ℂ)) ^ 12 ≠ 0 :=
    pow_ne_zero _ (mul_ne_zero (by norm_num) (by exact_mod_cast Real.pi_ne_zero))
  exact mul_div_mul_left _ _ scale

theorem exceptional_quotient_discriminant (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] :
    (quotientCurve z ell none).Δ =
      (ell : ℂ) ^ 12 * (sourceCurve (scaledExceptionalParameter z ell)).Δ := by
  rw [quotientCurve_discriminant]
  rw [exceptional_g₂_scale, exceptional_g₃_scale,
    SEAComplexJInvariant.sourceCurve_discriminant]
  ring

/-- The discriminant equation holds for the actual indexed quotient,
including its normalized Fricke model; it is not a proposed target equation. -/
theorem eta_conjugate_power_eq_actual_discriminant_ratio
    (z : UpperHalfPlane) (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    SEAEtaAnalyticNorm.conjugate ell z index ^ modulus ell =
      (quotientCurve z ell index).Δ / (sourceCurve z).Δ := by
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (NeZero.ne ell)
  have etaSource : ModularForm.eta (z : ℂ) ≠ 0 := ModularForm.eta_ne_zero z.2
  have etaScaled : ModularForm.eta ((ell : ℂ) * (z : ℂ)) ≠ 0 :=
    ModularForm.eta_ne_zero (SEAEtaFricke.scaled_upper _ ell (NeZero.pos ell) z.2)
  cases index with
  | some r =>
      rw [SEAComplexJModelIsomorphism.ordinary_quotientCurve_eq_sourceCurve,
        source_discriminant_ratio]
      change (SEAEtaFricke.analyticEtaQuotient
        (((z : ℂ) + r.val) / ell) ell (SEAEtaParameters.sourceS ell)) ^
          modulus ell = _
      rw [source_eta_power]
      have scaled : (ell : ℂ) * (((z : ℂ) + r.val) / ell) = (z : ℂ) + r.val := by
        field_simp
      rw [scaled, eta_twentyfour_nat_shift]
      rfl
  | none =>
      rw [SEAEtaAnalyticNorm.conjugate,
        SEAEtaFricke.analytic_eta_quotient_fricke _ ell _ (NeZero.pos ell) z.2,
        div_pow, ← pow_mul, source_s_mul_modulus, source_eta_power,
        exceptional_quotient_discriminant,
        source_curve_discriminant, source_curve_discriminant]
      change (ell : ℂ) ^ 12 /
          (ModularForm.eta (z : ℂ) ^ 24 /
            ModularForm.eta ((ell : ℂ) * (z : ℂ)) ^ 24) =
        (ell : ℂ) ^ 12 *
          ((2 * (Real.pi : ℂ)) ^ 12 *
            ModularForm.eta ((ell : ℂ) * (z : ℂ)) ^ 24) /
          ((2 * (Real.pi : ℂ)) ^ 12 * ModularForm.eta (z : ℂ) ^ 24)
      field_simp [etaSource, etaScaled, Real.pi_ne_zero]

/-- Cross multiplication exposes the polynomial discriminant identity,
with no analytic normalization constant or quotient denominator left. -/
theorem actual_discriminant_cross
    (z : UpperHalfPlane) (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    SEAEtaAnalyticNorm.conjugate ell z index ^ modulus ell *
        ((basePeriodPair z).g₂ ^ 3 - 27 * (basePeriodPair z).g₃ ^ 2) =
      (quotientPeriodPair z ell index).g₂ ^ 3 -
        27 * (quotientPeriodPair z ell index).g₃ ^ 2 := by
  have sourceNonzero : (sourceCurve z).Δ ≠ 0 :=
    isUnit_iff_ne_zero.mp (sourceCurve z).isUnit_Δ
  have cross := (eq_div_iff sourceNonzero).mp
    (eta_conjugate_power_eq_actual_discriminant_ratio z ell index)
  simpa only [SEAComplexJInvariant.sourceCurve_discriminant,
    quotientCurve_discriminant] using cross

end Cryptopals.SEAEtaActualDiscriminant59
