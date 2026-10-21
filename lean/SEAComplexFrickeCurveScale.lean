import SEAComplexExceptionalCurveScale
import Mathlib.NumberTheory.ModularForms.Identities
import Mathlib.Tactic

set_option autoImplicit false

/-! The modular `S` transformation gives an explicit second coordinate
change from the exceptional quotient cubic to the standard Fricke cubic. -/
namespace Cryptopals.SEAComplexFrickeCurveScale

open ModularForm
open UpperHalfPlane hiding I
open scoped MatrixGroups Manifold
open SEAComplexExceptionalScale
open SEAComplexFrickePeriod
open SEAComplexWeierstrassCurve
open SEAComplexJInvariant
open SEAComplexExceptionalCurveScale
open SEAComplexLatticeEisensteinBase
open SEAComplexPeriodPair
open SEAComplexQuotientPeriods
open SEAComplexAllQuotientPeriods
open SEAComplexEtaQuotientCoordinates

theorem modularForm_S (k : ℕ) (f : ModularForm 𝒮ℒ k)
    (z : UpperHalfPlane) :
    f (ModularGroup.S • z) = (z : ℂ) ^ k * f z := by
  have member : (ModularGroup.S : GL (Fin 2) ℝ) ∈ 𝒮ℒ := ⟨ModularGroup.S, rfl⟩
  have h : (⇑f ∣[(k : ℤ)] ModularGroup.S) = ⇑f := by
    simpa only [SL_slash] using
      (SlashInvariantForm.slash_action_eqn f
        (ModularGroup.S : GL (Fin 2) ℝ) member)
  have hz := congrFun h z
  rw [SlashInvariantForm.slash_S_apply] at hz
  simp only [zpow_neg, zpow_natCast] at hz
  have hz' : f (ModularGroup.S • z) * ((z : ℂ) ^ k)⁻¹ = f z := by
    simpa only [UpperHalfPlane.modular_S_smul, neg_inv, one_div] using hz
  have nz : (z : ℂ) ^ k ≠ 0 := pow_ne_zero _ z.ne_zero
  calc
    f (ModularGroup.S • z) =
        (f (ModularGroup.S • z) * ((z : ℂ) ^ k)⁻¹) * (z : ℂ) ^ k := by
          field_simp [nz]
    _ = f z * (z : ℂ) ^ k := by rw [hz']
    _ = (z : ℂ) ^ k * f z := mul_comm _ _

theorem base_g₂_fricke (τ : UpperHalfPlane) (ell : ℕ) [NeZero ell] :
    (basePeriodPair (frickeParameter τ ell)).g₂ =
      (scaledExceptionalParameter τ ell : ℂ) ^ 4 *
        (basePeriodPair (scaledExceptionalParameter τ ell)).g₂ := by
  rw [base_g₂_normalized, base_g₂_normalized,
    SEAComplexJInvariant.frickeParameter_eq_S_scaled,
    modularForm_S 4 (ModularForm.E (by norm_num : 3 ≤ 4))]
  ring

theorem base_g₃_fricke (τ : UpperHalfPlane) (ell : ℕ) [NeZero ell] :
    (basePeriodPair (frickeParameter τ ell)).g₃ =
      (scaledExceptionalParameter τ ell : ℂ) ^ 6 *
        (basePeriodPair (scaledExceptionalParameter τ ell)).g₃ := by
  rw [base_g₃_normalized, base_g₃_normalized,
    SEAComplexJInvariant.frickeParameter_eq_S_scaled,
    modularForm_S 6 (ModularForm.E (by norm_num : 3 ≤ 6))]
  ring

theorem exceptional_fricke_g₂ (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] :
    (basePeriodPair (frickeParameter τ ell)).g₂ =
      (τ : ℂ) ^ 4 * (quotientPeriodPair τ ell none).g₂ := by
  rw [base_g₂_fricke, exceptional_g₂_scale]
  change ((ell : ℂ) * (τ : ℂ)) ^ 4 *
      (basePeriodPair (scaledExceptionalParameter τ ell)).g₂ =
    (τ : ℂ) ^ 4 * ((ell : ℂ) ^ 4 *
      (basePeriodPair (scaledExceptionalParameter τ ell)).g₂)
  ring

theorem exceptional_fricke_g₃ (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] :
    (basePeriodPair (frickeParameter τ ell)).g₃ =
      (τ : ℂ) ^ 6 * (quotientPeriodPair τ ell none).g₃ := by
  rw [base_g₃_fricke, exceptional_g₃_scale]
  change ((ell : ℂ) * (τ : ℂ)) ^ 6 *
      (basePeriodPair (scaledExceptionalParameter τ ell)).g₃ =
    (τ : ℂ) ^ 6 * ((ell : ℂ) ^ 6 *
      (basePeriodPair (scaledExceptionalParameter τ ell)).g₃)
  ring

noncomputable def frickeScalingChange (τ : UpperHalfPlane) :
    WeierstrassCurve.VariableChange ℂ where
  u := Units.mk0 (-1 / (τ : ℂ)) (div_ne_zero (by norm_num) τ.ne_zero)
  r := 0
  s := 0
  t := 0

theorem exceptional_curve_explicit_fricke (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)] :
    frickeScalingChange τ • quotientCurve τ ell none =
      sourceCurve (frickeParameter τ ell) := by
  ext <;>
    simp [WeierstrassCurve.variableChange_def, frickeScalingChange,
      quotientCurve, sourceCurve, Units.val_inv_eq_inv_val] <;>
    field_simp [τ.ne_zero] <;>
    simp [exceptional_fricke_g₂, exceptional_fricke_g₃]

/-- The entire prime-index family has a specified, invertible coordinate
change to the standard curve at its eta parameter. -/
noncomputable def indexedScalingChange (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] : Option (Fin ell) →
      WeierstrassCurve.VariableChange ℂ
  | none => frickeScalingChange τ
  | some _ => 1

theorem indexed_curve_explicit_standard (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    indexedScalingChange τ ell index • quotientCurve τ ell index =
      sourceCurve (quotientAnalyticParameter τ ell index) := by
  cases index with
  | none =>
      simpa [indexedScalingChange, quotientAnalyticParameter] using
        exceptional_curve_explicit_fricke τ ell
  | some r =>
      simpa [indexedScalingChange, quotientAnalyticParameter] using
        SEAComplexJModelIsomorphism.ordinary_quotientCurve_eq_sourceCurve τ ell r

end Cryptopals.SEAComplexFrickeCurveScale
