import SEAEtaGamma0Matrix
import SEAEtaHolomorphic
import SEAEtaTranslation
import Mathlib.NumberTheory.ModularForms.Discriminant
import Mathlib.Tactic

/-! The determinant-one scaling bridge gives a genuinely modular level-`ell`
function: the ratio of two weight-twelve discriminants. The eta quotient is
a twelfth root of a power of this ratio; its character is a further step. -/
namespace Cryptopals.SEAEtaGamma0Discriminant

open UpperHalfPlane ModularForm
open scoped MatrixGroups

theorem scaled_action_and_denom (ell : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : ℍ) :
    ∃ B : SL(2, ℤ),
      SEAEtaGamma0Matrix.scaleUpper ell positive (A • z) =
        B • SEAEtaGamma0Matrix.scaleUpper ell positive z ∧
      denom (B : GL (Fin 2) ℝ) (SEAEtaGamma0Matrix.scaleUpper ell positive z) =
        denom (A : GL (Fin 2) ℝ) z := by
  obtain ⟨B, numerator, denominator⟩ :=
    SEAEtaGamma0Matrix.gamma0_scaled_fraction ell A member
  refine ⟨B, ?_, ?_⟩
  · apply UpperHalfPlane.ext
    change (ell : ℂ) * ↑(A • z) =
      ↑(B • SEAEtaGamma0Matrix.scaleUpper ell positive z)
    rw [UpperHalfPlane.coe_specialLinearGroup_apply A z,
      UpperHalfPlane.coe_specialLinearGroup_apply B
        (SEAEtaGamma0Matrix.scaleUpper ell positive z)]
    change (ell : ℂ) *
        (((A 0 0 : ℂ) * z + (A 0 1 : ℂ)) /
          ((A 1 0 : ℂ) * z + (A 1 1 : ℂ))) =
        (((B 0 0 : ℂ) * ((ell : ℂ) * z) + (B 0 1 : ℂ)) /
          ((B 1 0 : ℂ) * ((ell : ℂ) * z) + (B 1 1 : ℂ)))
    rw [numerator z, denominator z]
    ring
  · change (B 1 0 : ℂ) * ((ell : ℂ) * z) + (B 1 1 : ℂ) =
      (A 1 0 : ℂ) * z + (A 1 1 : ℂ)
    exact denominator z

theorem discriminant_transform (A : SL(2, ℤ)) (z : ℍ) :
    CuspForm.discriminant (A • z) =
      (denom (A : GL (Fin 2) ℝ) z)^12 * CuspForm.discriminant z := by
  have member : (A : GL (Fin 2) ℝ) ∈ 𝒮ℒ := ⟨A, rfl⟩
  simpa [ModularGroup.sl_moeb, UpperHalfPlane.denom] using
    (SlashInvariantForm.slash_action_eqn' CuspForm.discriminant member z)

/-- The level-`ell` discriminant ratio is a genuine weight-zero
`Γ₀(ell)`-invariant function on the upper half-plane. -/
theorem discriminant_ratio_gamma0 (ell : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : ℍ) :
    CuspForm.discriminant (A • z) /
      CuspForm.discriminant
        (SEAEtaGamma0Matrix.scaleUpper ell positive (A • z)) =
    CuspForm.discriminant z /
      CuspForm.discriminant (SEAEtaGamma0Matrix.scaleUpper ell positive z) := by
  obtain ⟨B, action, equalDenom⟩ :=
    scaled_action_and_denom ell positive A member z
  rw [discriminant_transform A z, action,
    discriminant_transform B (SEAEtaGamma0Matrix.scaleUpper ell positive z),
    equalDenom]
  have denNonzero : denom (A : GL (Fin 2) ℝ) z ≠ 0 :=
    UpperHalfPlane.denom_ne_zero _ z
  have scaleNonzero : CuspForm.discriminant
      (SEAEtaGamma0Matrix.scaleUpper ell positive z) ≠ 0 := by
    simpa [CuspForm.coe_discriminant] using
      (ModularForm.discriminant_ne_zero
        (SEAEtaGamma0Matrix.scaleUpper ell positive z))
  field_simp

/-- The actual source eta quotient is a twelfth root of a power of the
discriminant ratio. The exponent `2*s` is kept exactly as in Python/C#. -/
theorem eta_quotient_twelfth_power (ell s : ℕ) (positive : 0 < ell) (z : ℍ) :
    (SEAEtaHolomorphic.quotientOnH ell s z)^12 =
      (CuspForm.discriminant z /
        CuspForm.discriminant
          (SEAEtaGamma0Matrix.scaleUpper ell positive z))^s := by
  simp [SEAEtaHolomorphic.quotientOnH,
    SEAEtaFricke.analyticEtaQuotient,
    CuspForm.coe_discriminant, ModularForm.discriminant,
    SEAEtaGamma0Matrix.scaleUpper,
    div_pow, ← pow_mul, mul_comm, mul_assoc]

/-- On `Γ₀(ell)` the actual eta quotient has at most a twelfth-root-of-unity
character. Triviality of that character for the source's chosen `s` remains
to be proved before using full modular descent. -/
theorem eta_quotient_twelfth_power_gamma0 (ell s : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : ℍ) :
    (SEAEtaHolomorphic.quotientOnH ell s (A • z))^12 =
      (SEAEtaHolomorphic.quotientOnH ell s z)^12 := by
  rw [eta_quotient_twelfth_power ell s positive (A • z),
    eta_quotient_twelfth_power ell s positive z,
    discriminant_ratio_gamma0 ell positive A member z]

/-- The residual factor at an arbitrary `Γ₀(ell)` element is pointwise
a twelfth root of unity. Constancy in `z` and triviality for the selected
source exponent require additional arguments. -/
theorem eta_quotient_factor_twelfth (ell s : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : ℍ) :
    (SEAEtaHolomorphic.quotientOnH ell s (A • z) /
      SEAEtaHolomorphic.quotientOnH ell s z)^12 = 1 := by
  rw [div_pow, eta_quotient_twelfth_power_gamma0 ell s positive A member z]
  exact div_self (pow_ne_zero _ (SEAEtaHolomorphic.quotient_nonzero z ell s positive))

/-- The source's chosen exponent kills the character on the translation
generator, expressed as the actual modular-group action. -/
theorem source_eta_quotient_T (ell : ℕ) (positive : 0 < ell) (z : ℍ) :
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
      (ModularGroup.T • z) =
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z := by
  change SEAEtaFricke.analyticEtaQuotient (↑(ModularGroup.T • z) : ℂ)
      ell (SEAEtaParameters.sourceS ell) =
    SEAEtaFricke.analyticEtaQuotient (z : ℂ)
      ell (SEAEtaParameters.sourceS ell)
  rw [UpperHalfPlane.modular_T_smul]
  simpa [UpperHalfPlane.coe_vadd, add_comm] using
    SEAEtaTranslation.analytic_eta_quotient_T (z : ℂ) ell positive

end Cryptopals.SEAEtaGamma0Discriminant
