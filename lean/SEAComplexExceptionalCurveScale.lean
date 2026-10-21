import SEAComplexJModelIsomorphism
import SEAComplexExceptionalEisenstein
import Mathlib.Tactic

set_option autoImplicit false

/-! An explicit, invertible coordinate scaling identifies the exceptional
quotient cubic with the standard cubic at `ell * τ`. The remaining Fricke
change of period basis is handled by the same-`j` isomorphism theorem. -/
namespace Cryptopals.SEAComplexExceptionalCurveScale

open SEAComplexAllQuotientPeriods
open SEAComplexExceptionalPeriodEquality
open SEAComplexExceptionalScale
open SEAComplexExceptionalEisenstein
open SEAComplexPeriodPair
open SEAComplexWeierstrassCurve
open SEAComplexJInvariant

noncomputable def exceptionalScalingChange (ell : ℕ) [NeZero ell] :
    WeierstrassCurve.VariableChange ℂ where
  u := Units.mk0 (ell : ℂ) (by exact_mod_cast (NeZero.ne ell))
  r := 0
  s := 0
  t := 0

theorem exceptional_g₂_scale (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] :
    (quotientPeriodPair τ ell none).g₂ =
      (ell : ℂ) ^ 4 *
        (basePeriodPair (scaledExceptionalParameter τ ell)).g₂ := by
  change (exceptionalPeriodPair τ ell).g₂ = _
  rw [PeriodPair.g₂, PeriodPair.g₂, exceptional_G_scale]
  ring

theorem exceptional_g₃_scale (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] :
    (quotientPeriodPair τ ell none).g₃ =
      (ell : ℂ) ^ 6 *
        (basePeriodPair (scaledExceptionalParameter τ ell)).g₃ := by
  change (exceptionalPeriodPair τ ell).g₃ = _
  rw [PeriodPair.g₃, PeriodPair.g₃, exceptional_G_scale]
  ring

theorem exceptional_curve_explicit_scale (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)] :
    exceptionalScalingChange ell • quotientCurve τ ell none =
      sourceCurve (scaledExceptionalParameter τ ell) := by
  have ell_nonzero : (ell : ℂ) ≠ 0 := by
    exact_mod_cast (NeZero.ne ell)
  ext <;>
    simp [WeierstrassCurve.variableChange_def,
      exceptionalScalingChange, quotientCurve, sourceCurve,
      exceptional_g₂_scale τ ell, exceptional_g₃_scale τ ell,
      Units.val_inv_eq_inv_val] <;>
    field_simp [ell_nonzero]

end Cryptopals.SEAComplexExceptionalCurveScale
