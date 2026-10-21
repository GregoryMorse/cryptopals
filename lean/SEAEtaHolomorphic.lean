import SEAEtaFricke

/-! The source eta quotient has no zeros or poles in the upper half-plane.
This is the analytic interior needed when its finite conjugate power sums
are later descended to level-one modular functions. -/

namespace Cryptopals.SEAEtaHolomorphic

open Complex ModularForm UpperHalfPlane
open scoped Manifold

noncomputable def quotientOnH (ell s : ℕ) (z : ℍ) : ℂ :=
  SEAEtaFricke.analyticEtaQuotient (z : ℂ) ell s

theorem quotient_nonzero (z : ℍ) (ell s : ℕ) (positive : 0 < ell) :
    quotientOnH ell s z ≠ 0 := by
  unfold quotientOnH SEAEtaFricke.analyticEtaQuotient
  exact pow_ne_zero _ <| div_ne_zero (eta_ne_zero z.2)
    (eta_ne_zero (SEAEtaFricke.scaled_upper (z : ℂ) ell positive z.2))

/-- The underlying complex eta quotient is differentiable at every point
of the upper half-plane; the explicit form composes with the ordinary SEA
translation maps without any new eta regularity assumptions. -/
theorem quotient_differentiableAt (z : ℂ)
    (upper : z ∈ upperHalfPlaneSet) (ell s : ℕ) (positive : 0 < ell) :
    DifferentiableAt ℂ (fun x : ℂ => SEAEtaFricke.analyticEtaQuotient x ell s) z := by
  have scaledUpper := SEAEtaFricke.scaled_upper z ell positive upper
  have scaledMap : DifferentiableAt ℂ (fun x : ℂ => (ell : ℂ) * x) z := by
    fun_prop
  have scaled : DifferentiableAt ℂ
      (fun x : ℂ => ModularForm.eta ((ell : ℂ) * x)) z :=
    (differentiableAt_eta_of_mem_upperHalfPlaneSet scaledUpper).comp z
      scaledMap
  exact ((differentiableAt_eta_of_mem_upperHalfPlaneSet upper).div scaled
    (eta_ne_zero scaledUpper)).pow (2 * s)

theorem quotient_holomorphic (ell s : ℕ) (positive : 0 < ell) :
    MDiff (quotientOnH ell s) := by
  rw [UpperHalfPlane.mdifferentiable_iff]
  have analyticOn : DifferentiableOn ℂ
      (fun x : ℂ =>
        (ModularForm.eta x / ModularForm.eta ((ell : ℂ) * x)) ^ (2 * s))
      upperHalfPlaneSet := by
    intro z upper
    exact (quotient_differentiableAt z upper ell s positive).differentiableWithinAt
  apply analyticOn.congr
  intro z upper
  simp [quotientOnH, SEAEtaFricke.analyticEtaQuotient,
    ofComplex_apply_of_im_pos upper]

end Cryptopals.SEAEtaHolomorphic
