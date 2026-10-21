import SEAEtaFricke

/-! Translation by one for the analytic eta quotient. This checks that the
source's `12*v = s*(ell-1)` is exactly the phase-cancellation condition. -/

namespace Cryptopals.SEAEtaTranslation

open Complex ModularForm

theorem qParam_one_nat_shift (z : ℂ) (k : ℕ) :
    Function.Periodic.qParam 1 (z + k) = Function.Periodic.qParam 1 z := by
  simp [Function.Periodic.qParam, mul_add, Complex.exp_add]
  rw [show (2 : ℂ) * Real.pi * I * k = k * (2 * Real.pi * I) by ring]
  simp

theorem qParam_twentyfour_nat_shift (z : ℂ) (k : ℕ) :
    Function.Periodic.qParam 24 (z + k) =
      Complex.exp (2 * Real.pi * I * k / 24) *
        Function.Periodic.qParam 24 z := by
  unfold Function.Periodic.qParam
  have cast24 : ((24 : ℝ) : ℂ) = 24 := by norm_num
  rw [cast24]
  rw [show 2 * (Real.pi : ℂ) * I * (z + k) / 24 =
      2 * Real.pi * I * k / 24 + 2 * Real.pi * I * z / 24 by ring]
  rw [Complex.exp_add]

theorem eta_nat_shift (z : ℂ) (k : ℕ) :
    ModularForm.eta (z + k) =
      Complex.exp (2 * Real.pi * I * k / 24) * ModularForm.eta z := by
  rw [ModularForm.eta, ModularForm.eta,
    qParam_twentyfour_nat_shift z k]
  simp only [ModularForm.eta_q, qParam_one_nat_shift]
  ring

theorem source_pole_additive (ell : ℕ) (positive : 0 < ell) :
    Cryptopals.SEAEtaParameters.sourceS ell * ell =
      Cryptopals.SEAEtaParameters.sourceS ell +
        12 * Cryptopals.SEAEtaParameters.sourceV ell := by
  have h := Cryptopals.SEAEtaParameters.source_v_pole_identity ell
  have sub : Cryptopals.SEAEtaParameters.sourceS ell * (ell-1) =
      Cryptopals.SEAEtaParameters.sourceS ell * ell -
        Cryptopals.SEAEtaParameters.sourceS ell := by
    rw [Nat.mul_sub_left_distrib]
    simp
  rw [sub] at h
  have bound : Cryptopals.SEAEtaParameters.sourceS ell ≤
      Cryptopals.SEAEtaParameters.sourceS ell * ell := by
    exact Nat.le_mul_of_pos_right _ positive
  omega

theorem source_phase_cancel (ell : ℕ) (positive : 0 < ell) :
    (Complex.exp (2 * Real.pi * I / 24)) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell) =
      (Complex.exp (2 * Real.pi * I * ell / 24)) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell) := by
  let s := Cryptopals.SEAEtaParameters.sourceS ell
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  have h : (s : ℂ) * ell = s + 12 * v := by
    exact_mod_cast source_pole_additive ell positive
  have exponent : (2 * s : ℂ) * (2 * Real.pi * I * ell / 24) =
      (2 * s : ℂ) * (2 * Real.pi * I / 24) +
        (v : ℂ) * (2 * Real.pi * I) := by
    linear_combination (Real.pi : ℂ) * I / 6 * h
  rw [← Complex.exp_nat_mul, ← Complex.exp_nat_mul]
  push_cast
  change Complex.exp ((2 * s : ℂ) * (2 * Real.pi * I / 24)) =
    Complex.exp ((2 * s : ℂ) * (2 * Real.pi * I * ell / 24))
  rw [exponent, Complex.exp_add]
  simp

/-- The source's selected exponent makes its analytic eta quotient invariant
under translation by one, the missing `T` transformation beside Fricke `S`. -/
theorem analytic_eta_quotient_T (z : ℂ) (ell : ℕ)
    (positive : 0 < ell) :
    SEAEtaFricke.analyticEtaQuotient (z + 1) ell
        (SEAEtaParameters.sourceS ell) =
      SEAEtaFricke.analyticEtaQuotient z ell
        (SEAEtaParameters.sourceS ell) := by
  have scaled : (ell : ℂ) * (z + 1) = (ell : ℂ) * z + ell := by ring
  simp only [SEAEtaFricke.analyticEtaQuotient, scaled]
  have etaOne : ModularForm.eta (z + 1) =
      Complex.exp (2 * Real.pi * I / 24) * ModularForm.eta z := by
    simpa using eta_nat_shift z 1
  rw [etaOne, eta_nat_shift ((ell : ℂ) * z) ell]
  rw [div_pow, div_pow, mul_pow, mul_pow]
  rw [← source_phase_cancel ell positive]
  have phaseNonzero :
      (Complex.exp (2 * Real.pi * I / 24)) ^
        (2 * SEAEtaParameters.sourceS ell) ≠ 0 := by
    exact pow_ne_zero _ (Complex.exp_ne_zero _)
  field_simp [phaseNonzero]

end Cryptopals.SEAEtaTranslation
