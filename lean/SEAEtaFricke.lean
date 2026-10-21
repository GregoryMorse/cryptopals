import SEAEtaParameters
import Mathlib.NumberTheory.ModularForms.Discriminant

/-! Derive the Fricke inversion of the eta quotient from Mathlib's exact
Dedekind-eta `S` transformation. The exponent `2*s` removes square-root
branch ambiguity and produces the exceptional `ell^s` factor. -/

namespace Cryptopals.SEAEtaFricke

open Complex ModularForm UpperHalfPlane

theorem complex_sqrt_square {z : ℂ} (nonzero : z ≠ 0) :
    (Complex.sqrt z)^2 = z := by
  rw [sqrt_eq_exp nonzero, ← Complex.exp_nat_mul]
  have exponent : (2 : ℂ) * (Complex.log z / 2) = Complex.log z := by ring
  norm_num only [Nat.cast_ofNat]
  rw [exponent, Complex.exp_log nonzero]

theorem eta_S (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    ModularForm.eta (-1/z) =
      (Complex.sqrt Complex.I)⁻¹ *
        (Complex.sqrt z * ModularForm.eta z) := by
  simpa [Function.comp_apply, Pi.smul_apply, smul_eq_mul, Pi.mul_apply]
    using (ModularForm.eta_comp_eq_csqrt_I_inv upper)

theorem sqrt_scaled_even (z : ℂ) (ell s : Nat)
    (positive : 0 < ell) (nonzero : z ≠ 0) :
    (Complex.sqrt ((ell : ℂ)*z))^(2*s) =
      (ell : ℂ)^s * (Complex.sqrt z)^(2*s) := by
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (Nat.ne_of_gt positive)
  have scaledNonzero : (ell : ℂ)*z ≠ 0 := mul_ne_zero ellNonzero nonzero
  calc
    (Complex.sqrt ((ell : ℂ)*z))^(2*s) =
        ((Complex.sqrt ((ell : ℂ)*z))^2)^s := by rw [pow_mul]
    _ = ((ell : ℂ)*z)^s := by rw [complex_sqrt_square scaledNonzero]
    _ = (ell : ℂ)^s * z^s := mul_pow _ _ _
    _ = (ell : ℂ)^s * ((Complex.sqrt z)^2)^s := by
      rw [complex_sqrt_square nonzero]
    _ = (ell : ℂ)^s * (Complex.sqrt z)^(2*s) := by rw [pow_mul]

theorem scaled_upper (z : ℂ) (ell : Nat)
    (positive : 0 < ell) (upper : z ∈ upperHalfPlaneSet) :
    (ell : ℂ)*z ∈ upperHalfPlaneSet := by
  change 0 < z.im at upper
  change 0 < ((ell : ℂ)*z).im
  have scalePositive : (0 : ℝ) < ell := by exact_mod_cast positive
  simpa [Complex.mul_im] using mul_pos scalePositive upper

/-- The even power cancels both square-root branches and gives the exact
Fricke factor. This cross-multiplied form needs no division convention. -/
theorem eta_fricke_cross (z : ℂ) (ell s : Nat)
    (positive : 0 < ell)
    (upper : z ∈ upperHalfPlaneSet)
    (upperScaled : (ell : ℂ)*z ∈ upperHalfPlaneSet) :
    (ModularForm.eta (-1/((ell : ℂ)*z)))^(2*s) *
      (ModularForm.eta z)^(2*s) =
    (ell : ℂ)^s * (ModularForm.eta (-1/z))^(2*s) *
      (ModularForm.eta ((ell : ℂ)*z))^(2*s) := by
  have nonzero : z ≠ 0 := by
    intro zero
    subst z
    simp at upper
  rw [eta_S _ upperScaled, eta_S _ upper]
  simp only [mul_pow]
  rw [sqrt_scaled_even z ell s positive nonzero]
  ring

theorem eta_fricke_cross_auto (z : ℂ) (ell s : Nat)
    (positive : 0 < ell) (upper : z ∈ upperHalfPlaneSet) :
    (ModularForm.eta (-1/((ell : ℂ)*z)))^(2*s) *
      (ModularForm.eta z)^(2*s) =
    (ell : ℂ)^s * (ModularForm.eta (-1/z))^(2*s) *
      (ModularForm.eta ((ell : ℂ)*z))^(2*s) :=
  eta_fricke_cross z ell s positive upper (scaled_upper z ell positive upper)

theorem inverted_upper (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    -1/z ∈ upperHalfPlaneSet := by
  have positive := UpperHalfPlane.im_pnat_div_pos 1 (⟨z, upper⟩ : ℍ)
  simpa [neg_div] using positive

/-- Fricke inversion for the analytic eta quotient itself. The source's
exceptional `ell^s / f(q^ell)` is the q-expansion of this transformed term;
identifying all its global conjugates is a further modular-fiber theorem. -/
theorem eta_fricke_quotient (z : ℂ) (ell s : Nat)
    (positive : 0 < ell) (upper : z ∈ upperHalfPlaneSet) :
    (ModularForm.eta (-1/((ell : ℂ)*z)) /
      ModularForm.eta (-1/z))^(2*s) =
      (ell : ℂ)^s *
        (ModularForm.eta ((ell : ℂ)*z) / ModularForm.eta z)^(2*s) := by
  have etaZ : ModularForm.eta z ≠ 0 := ModularForm.eta_ne_zero upper
  have etaInv : ModularForm.eta (-1/z) ≠ 0 :=
    ModularForm.eta_ne_zero (inverted_upper z upper)
  rw [div_pow, div_pow]
  rw [← mul_div_assoc]
  apply (div_eq_div_iff (pow_ne_zero _ etaInv) (pow_ne_zero _ etaZ)).mpr
  have cross := eta_fricke_cross_auto z ell s positive upper
  calc
    (ModularForm.eta (-1/((ell : ℂ)*z)))^(2*s) *
        (ModularForm.eta z)^(2*s) =
      (ell : ℂ)^s * (ModularForm.eta (-1/z))^(2*s) *
        (ModularForm.eta ((ell : ℂ)*z))^(2*s) := cross
    _ = (ell : ℂ)^s *
        (ModularForm.eta ((ell : ℂ)*z))^(2*s) *
        (ModularForm.eta (-1/z))^(2*s) := by ring

theorem eta_fricke_reciprocal (z : ℂ) (ell s : Nat)
    (positive : 0 < ell) (upper : z ∈ upperHalfPlaneSet) :
    (ModularForm.eta (-1/((ell : ℂ)*z)) /
      ModularForm.eta (-1/z))^(2*s) =
      (ell : ℂ)^s /
        (ModularForm.eta z /
          ModularForm.eta ((ell : ℂ)*z))^(2*s) := by
  have etaZ : ModularForm.eta z ≠ 0 := ModularForm.eta_ne_zero upper
  have etaScaled : ModularForm.eta ((ell : ℂ)*z) ≠ 0 :=
    ModularForm.eta_ne_zero (scaled_upper z ell positive upper)
  rw [eta_fricke_quotient z ell s positive upper]
  simp only [div_pow]
  field_simp [etaZ, etaScaled]

noncomputable def analyticEtaQuotient (z : ℂ) (ell s : Nat) : ℂ :=
  (ModularForm.eta z / ModularForm.eta ((ell : ℂ)*z))^(2*s)

/-- The actual Fricke transformation of the analytic eta quotient. This
discharges the exceptional `ell^s` multiplier used by the source generator;
the assertion that its other conjugates form the isogeny fiber is separate. -/
theorem analytic_eta_quotient_fricke (z : ℂ) (ell s : Nat)
    (positive : 0 < ell) (upper : z ∈ upperHalfPlaneSet) :
    analyticEtaQuotient (-1/((ell : ℂ)*z)) ell s =
      (ell : ℂ)^s / analyticEtaQuotient z ell s := by
  have nonzero : z ≠ 0 := by
    intro zero
    subst z
    simp at upper
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (Nat.ne_of_gt positive)
  have scaled : (ell : ℂ)*(-1/((ell : ℂ)*z)) = -1/z := by
    field_simp [ellNonzero, nonzero]
  simpa [analyticEtaQuotient, scaled] using
    (eta_fricke_reciprocal z ell s positive upper)

end Cryptopals.SEAEtaFricke
