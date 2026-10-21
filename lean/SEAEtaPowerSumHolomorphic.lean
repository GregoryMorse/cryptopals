import SEAEtaHolomorphic
import SEAEtaAnalyticPowerSum

/-! All ordinary and exceptional analytic eta conjugates in a Newton power
sum are holomorphic on the upper half-plane. This removes possible interior
poles; level-one modular invariance and cusp growth are separate. -/

namespace Cryptopals.SEAEtaPowerSumHolomorphic

open Complex ModularForm UpperHalfPlane
open Cryptopals.SEAEtaAnalyticPowerSum
open scoped Manifold

theorem ordinary_term_differentiableAt (z : ℂ)
    (upper : z ∈ upperHalfPlaneSet) (ell r i : ℕ)
    (positive : 0 < ell) :
    DifferentiableAt ℂ
      (fun x : ℂ =>
        (Cryptopals.SEAEtaFricke.analyticEtaQuotient ((x + r) / ell)
          ell (Cryptopals.SEAEtaParameters.sourceS ell))^i) z := by
  have translatedUpper := Cryptopals.SEAEtaAnalyticConjugates.translated_upper
    z ell r positive upper
  have affine : DifferentiableAt ℂ (fun x : ℂ => (x + r) / ell) z := by
    fun_prop
  exact ((Cryptopals.SEAEtaHolomorphic.quotient_differentiableAt
    ((z + r) / ell) translatedUpper ell
    (Cryptopals.SEAEtaParameters.sourceS ell) positive).comp z affine).pow i

theorem ordinary_sum_differentiableAt (z : ℂ)
    (upper : z ∈ upperHalfPlaneSet) (ell i : ℕ)
    (positive : 0 < ell) :
    DifferentiableAt ℂ (fun x : ℂ => ordinarySum x ell i) z := by
  unfold ordinarySum
  apply DifferentiableAt.fun_sum
  intro r _
  exact ordinary_term_differentiableAt z upper ell r i positive

theorem exceptional_quotient_nonzero (z : ℂ)
    (upper : z ∈ upperHalfPlaneSet) (ell s : ℕ)
    (positive : 0 < ell) :
    Cryptopals.SEAEtaFricke.analyticEtaQuotient z ell s ≠ 0 := by
  simpa [Cryptopals.SEAEtaHolomorphic.quotientOnH] using
    Cryptopals.SEAEtaHolomorphic.quotient_nonzero
      ⟨z, upper⟩ ell s positive

/-- Fricke inversion expresses the exceptional conjugate as a reciprocal
of the nonvanishing base quotient, giving holomorphicity without
differentiating a fractional-linear eta expression from scratch. -/
theorem exceptional_differentiableOn (ell i : ℕ) (positive : 0 < ell) :
    DifferentiableOn ℂ (fun z : ℂ => exceptionalValue z ell i)
      upperHalfPlaneSet := by
  have reciprocal : DifferentiableOn ℂ
      (fun z : ℂ =>
        ((ell : ℂ) ^ (Cryptopals.SEAEtaParameters.sourceS ell) /
          Cryptopals.SEAEtaFricke.analyticEtaQuotient z ell
            (Cryptopals.SEAEtaParameters.sourceS ell))^i)
      upperHalfPlaneSet := by
    intro z upper
    have numerator : DifferentiableAt ℂ
        (fun _ : ℂ => (ell : ℂ) ^ Cryptopals.SEAEtaParameters.sourceS ell) z :=
      differentiableAt_const _
    exact ((numerator.div
      (Cryptopals.SEAEtaHolomorphic.quotient_differentiableAt z upper ell
        (Cryptopals.SEAEtaParameters.sourceS ell) positive)
      (exceptional_quotient_nonzero z upper ell
        (Cryptopals.SEAEtaParameters.sourceS ell) positive)).pow i).differentiableWithinAt
  apply reciprocal.congr
  intro z upper
  unfold exceptionalValue
  rw [Cryptopals.SEAEtaFricke.analytic_eta_quotient_fricke z ell
    (Cryptopals.SEAEtaParameters.sourceS ell) positive upper]

theorem complete_power_sum_differentiableOn (ell i : ℕ)
    (positive : 0 < ell) :
    DifferentiableOn ℂ
      (fun z : ℂ => ordinarySum z ell i + exceptionalValue z ell i)
      upperHalfPlaneSet := by
  apply DifferentiableOn.add
  · intro z upper
    exact (ordinary_sum_differentiableAt z upper ell i positive).differentiableWithinAt
  · exact exceptional_differentiableOn ell i positive

/-- The source-identified complete Newton power sum is holomorphic at
every point of the upper half-plane, for every positive auxiliary level. -/
theorem complete_power_sum_holomorphic (ell i : ℕ)
    (positive : 0 < ell) :
    MDiff (fun z : ℍ => ordinarySum (z : ℂ) ell i +
      exceptionalValue (z : ℂ) ell i) := by
  rw [UpperHalfPlane.mdifferentiable_iff]
  apply (complete_power_sum_differentiableOn ell i positive).congr
  intro z upper
  simp [ofComplex_apply_of_im_pos upper]

end Cryptopals.SEAEtaPowerSumHolomorphic
