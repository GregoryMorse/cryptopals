import SEAEtaAnalyticEvaluation

/-! Evaluate the source's ordinary root-of-unity conjugates at the exact
translated local parameter. The finite coefficient filter and host arrays
are proved in `SEAEtaConjugates` and `SEAEtaHostRow`; this module connects
their underlying unit stream to the analytic eta quotient. -/

namespace Cryptopals.SEAEtaAnalyticTwists

open Cryptopals.SEAEtaAnalyticExpansion
open Cryptopals.SEAEtaAnalyticConjugates
open Cryptopals.SEAEtaAnalyticEvaluation

theorem root_norm_one (ell : ℕ) : ‖root ell‖ = 1 := by
  rw [root]
  have exponent : (2 * (Real.pi : ℂ) * Complex.I / (ell : ℂ)) =
      ((2 * Real.pi / ell : ℝ) : ℂ) * Complex.I := by
    push_cast
    ring
  rw [exponent]
  exact Complex.norm_exp_ofReal_mul_I _

theorem twisted_q_norm (z : ℂ) (ell r : ℕ) :
    ‖(root ell)^r * q (z / ell)‖ = ‖q (z / ell)‖ := by
  rw [norm_mul, norm_pow, root_norm_one, one_pow, one_mul]

theorem translated_cusp_bound (z : ℂ) (ell r : ℕ)
    (positive : 0 < ell)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    2 * ‖q ((z + r) / ell)‖ < 1 := by
  rw [q_translated z ell r positive, twisted_q_norm]
  exact nearCusp

/-- The full source unit stream, evaluated at the twisted local parameter,
is exactly the corresponding ordinary analytic eta conjugate with the
source's root phase and integral pole factor. -/
theorem source_unit_ordinary_conjugate_local (z : ℂ) (ell r : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    seriesValue (fun n => PowerSeries.coeff n
      ((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell)))
        ((root ell)^r * q (z / ell)) =
      Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
        ell (Cryptopals.SEAEtaParameters.sourceS ell) *
      (root ell) ^ (r * Cryptopals.SEAEtaParameters.sourceV ell) *
      (q (z / ell)) ^ Cryptopals.SEAEtaParameters.sourceV ell := by
  have translatedUpper := translated_upper z ell r positive upper
  have translatedBound := translated_cusp_bound z ell r positive nearCusp
  have source := source_unit_matches_analytic_eta_local
    ((z + r) / ell) ell positive translatedUpper translatedBound
  rw [q_translated z ell r positive, mul_pow,
    ← pow_mul] at source
  simpa only [mul_assoc] using source

theorem source_unit_ordinary_euler_local (z : ℂ) (ell r : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    seriesValue (fun n => PowerSeries.coeff n
      ((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell)))
        ((root ell)^r * q (z / ell)) =
      (eulerFunction ((root ell)^r * q (z / ell)) /
        eulerFunction (q z)) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell) := by
  rw [source_unit_ordinary_conjugate_local z ell r
    positive upper nearCusp]
  exact analytic_ordinary_conjugate z ell r positive upper

/-- Every Newton power of the source unit at the twisted parameter equals
the corresponding analytic ordinary conjugate power, including the exact
`i*v` root phase and pole factor. -/
theorem source_unit_ordinary_power_local (z : ℂ) (ell r i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    seriesValue (fun n => PowerSeries.coeff n
      (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i))
        ((root ell)^r * q (z / ell)) =
      (Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
        ell (Cryptopals.SEAEtaParameters.sourceS ell))^i *
      (root ell) ^
        (r * (i * Cryptopals.SEAEtaParameters.sourceV ell)) *
      (q (z / ell)) ^
        (i * Cryptopals.SEAEtaParameters.sourceV ell) := by
  let x := (root ell)^r * q (z / ell)
  have bound : 2 * ‖x‖ < 1 := by
    simpa only [x, twisted_q_norm] using nearCusp
  have powered : x^ell = q z := by
    dsimp [x]
    rw [← q_translated z ell r positive]
    exact q_translated_power z ell r positive
  have evaluation := formal_quotient_power_euler_ratio_local
    ell positive x bound
      (2 * Cryptopals.SEAEtaParameters.sourceS ell * i)
  rw [powered] at evaluation
  have eulerValue :
      seriesValue (fun n => PowerSeries.coeff n
        (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
          (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)) x =
        (eulerFunction x / eulerFunction (q z)) ^
          (2 * Cryptopals.SEAEtaParameters.sourceS ell * i) := by
    simpa only [pow_mul] using evaluation
  exact eulerValue.trans
    (analytic_ordinary_power z ell r i positive upper).symm

/-- Evaluating the exact coefficient twist used by the formal Laurent
conjugates amounts to evaluating the untwisted stream at a twisted local
parameter and multiplying by the pole phase. This holds even before any
convergence assertion; the later cusp theorem supplies convergence. -/
theorem twisted_series_factor (zeta : ℂˣ) (weight r : ℕ)
    (coefficients : ℕ → ℂ) (t : ℂ) :
    seriesValue (fun n =>
      (((zeta ^ ((n : ℤ) - (weight : ℤ)) : ℂˣ) : ℂ)^r) *
        coefficients n) t =
      (((zeta ^ (-(weight : ℤ)) : ℂˣ) : ℂ)^r) *
        seriesValue coefficients (((zeta : ℂ)^r) * t) := by
  unfold seriesValue
  rw [← tsum_mul_left]
  apply tsum_congr
  intro n
  have exponent : (n : ℤ) - (weight : ℤ) =
      -(weight : ℤ) + (n : ℤ) := by ring
  change ((((zeta ^ ((n : ℤ) - (weight : ℤ)) : ℂˣ) : ℂ)^r) *
      coefficients n) * t^n = _
  rw [exponent, zpow_add]
  simp only [Units.val_mul, zpow_natCast, Units.val_pow_eq_pow_val,
    mul_pow]
  ring

noncomputable def rootUnit (ell : ℕ) : ℂˣ :=
  Units.mk0 (root ell) (by simp [root, Complex.exp_ne_zero])

@[simp] theorem root_unit_val (ell : ℕ) :
    (rootUnit ell : ℂ) = root ell := rfl

/-- The *literal* phase-weighted coefficient stream inside the formal
ordinary Laurent conjugate evaluates to its analytic conjugate value,
multiplied by the two explicit pole phases. -/
theorem formal_ordinary_stream_value_local (z : ℂ) (ell r i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    let weight := i * Cryptopals.SEAEtaParameters.sourceV ell
    let coefficients : ℕ → ℂ := fun n => PowerSeries.coeff n
      (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)
    seriesValue (fun n =>
      ((((rootUnit ell) ^ ((n : ℤ) - (weight : ℤ)) : ℂˣ) : ℂ)^r) *
        coefficients n) (q (z / ell)) =
      ((((rootUnit ell) ^ (-(weight : ℤ)) : ℂˣ) : ℂ)^r) *
        ((Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
          ell (Cryptopals.SEAEtaParameters.sourceS ell))^i *
          (root ell) ^ (r * weight) *
          (q (z / ell)) ^ weight) := by
  dsimp
  have factor := twisted_series_factor (rootUnit ell)
    (i * Cryptopals.SEAEtaParameters.sourceV ell) r
    (fun n => PowerSeries.coeff n
      (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i))
    (q (z / ell))
  simp only [Nat.cast_mul] at factor
  rw [factor, root_unit_val]
  rw [source_unit_ordinary_power_local z ell r i positive upper nearCusp]

theorem root_phase_cancel (ell r weight : ℕ) :
    ((((rootUnit ell) ^ (-(weight : ℤ)) : ℂˣ) : ℂ)^r) *
      (root ell)^(r * weight) = 1 := by
  simp only [zpow_neg, zpow_natCast, Units.val_inv_eq_inv_val,
    Units.val_pow_eq_pow_val, root_unit_val, inv_pow, ← pow_mul]
  rw [mul_comm r weight]
  exact inv_mul_cancel₀ (pow_ne_zero _ (by simp [root]))

/-- The formal ordinary Laurent conjugate's exact coefficient stream,
including its negative-exponent root phase, evaluates to the analytic
ordinary conjugate multiplied only by its local-parameter pole shift. -/
theorem formal_ordinary_stream_matches_eta_local (z : ℂ) (ell r i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    let weight := i * Cryptopals.SEAEtaParameters.sourceV ell
    let coefficients : ℕ → ℂ := fun n => PowerSeries.coeff n
      (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)
    seriesValue (fun n =>
      ((((rootUnit ell) ^ ((n : ℤ) - (weight : ℤ)) : ℂˣ) : ℂ)^r) *
        coefficients n) (q (z / ell)) =
      (Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
        ell (Cryptopals.SEAEtaParameters.sourceS ell))^i *
        (q (z / ell)) ^ weight := by
  dsimp
  have raw := formal_ordinary_stream_value_local z ell r i
    positive upper nearCusp
  dsimp at raw
  rw [raw]
  calc
    _ =
      (((rootUnit ell) ^
        (-(i * Cryptopals.SEAEtaParameters.sourceV ell : ℕ) : ℤ) : ℂˣ) : ℂ)^r *
        (root ell) ^ (r * (i * Cryptopals.SEAEtaParameters.sourceV ell)) *
        ((Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
          ell (Cryptopals.SEAEtaParameters.sourceS ell))^i *
          (q (z / ell)) ^ (i * Cryptopals.SEAEtaParameters.sourceV ell)) := by
      simp only [Nat.cast_mul, mul_assoc]
      ring
    _ = _ := by
      rw [root_phase_cancel, one_mul]

theorem twisted_laurent_coefficient (zeta : ℂˣ)
    (weight r n : ℕ) (coefficients : ℕ → ℂ) :
    (Cryptopals.SEAEtaConjugates.twistedConjugate
      zeta weight r coefficients).coeff ((n : ℤ) - (weight : ℤ)) =
        (((zeta ^ ((n : ℤ) - (weight : ℤ)) : ℂˣ) : ℂ)^r) *
          coefficients n := by
  have inside : 0 ≤ ((n : ℤ) - (weight : ℤ)) + (weight : ℤ) := by omega
  rw [Cryptopals.SEAEtaConjugates.twisted_conjugate_coefficient
    zeta weight r coefficients _ inside]
  have index : (((n : ℤ) - (weight : ℤ)) + (weight : ℤ)).toNat = n := by
    omega
  rw [index]

/-- The coefficients extracted from the *actual formal Laurent ordinary
conjugate* evaluate to its analytic eta conjugate after restoring the
integral local-parameter pole. The host's finite array agrees with these
same coefficients at all retained indices. -/
theorem formal_ordinary_laurent_value_local (z : ℂ) (ell r i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    let weight := i * Cryptopals.SEAEtaParameters.sourceV ell
    let coefficients : ℕ → ℂ := fun n => PowerSeries.coeff n
      (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)
    seriesValue (fun n =>
      (Cryptopals.SEAEtaConjugates.twistedConjugate
        (rootUnit ell) weight r coefficients).coeff
          ((n : ℤ) - (weight : ℤ))) (q (z / ell)) =
      (Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
        ell (Cryptopals.SEAEtaParameters.sourceS ell))^i *
        (q (z / ell)) ^ weight := by
  dsimp
  have coefficient (n : ℕ) := twisted_laurent_coefficient
    (rootUnit ell) (i * Cryptopals.SEAEtaParameters.sourceV ell) r n
    (fun k => PowerSeries.coeff k
      (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i))
  simp only [Nat.cast_mul] at coefficient
  simp_rw [coefficient]
  exact formal_ordinary_stream_matches_eta_local z ell r i
    positive upper nearCusp

end Cryptopals.SEAEtaAnalyticTwists
