import SEAEtaAnalyticPole

/-! Exact analytic q-parameters for the ordinary translated eta
conjugates. These identities are the bridge to the formal root-of-unity
filter, before the remaining series-evaluation and fiber theorems. -/

namespace Cryptopals.SEAEtaAnalyticConjugates

open Complex Cryptopals.SEAEtaAnalyticExpansion

noncomputable def root (ell : ℕ) : ℂ :=
  Complex.exp (2 * Real.pi * I / ell)

theorem root_primitive (ell : ℕ) (positive : 0 < ell) :
    IsPrimitiveRoot (root ell) ell := by
  exact Complex.isPrimitiveRoot_exp ell (Nat.ne_of_gt positive)

theorem local_q_power (z : ℂ) (ell : ℕ) (positive : 0 < ell) :
    (q (z / ell))^ell = q z := by
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (Nat.ne_of_gt positive)
  rw [← q_scaled]
  congr 1
  field_simp [ellNonzero]

/-- Moving to the `r`-th ordinary conjugate twists its local q-parameter
by the `r`-th power of the primitive ell-th root of unity. -/
theorem q_translated (z : ℂ) (ell r : ℕ) (positive : 0 < ell) :
    q ((z + r) / ell) = (root ell)^r * q (z / ell) := by
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (Nat.ne_of_gt positive)
  have exponent :
      2 * Real.pi * I * ((z + r) / ell) =
        (r : ℂ) * (2 * Real.pi * I / ell) +
          2 * Real.pi * I * (z / ell) := by
    field_simp [ellNonzero]
    ring
  simp only [q, root, Function.Periodic.qParam]
  rw [show ((1 : ℝ) : ℂ) = 1 by norm_num, div_one]
  rw [exponent, Complex.exp_add, ← Complex.exp_nat_mul]
  simp

theorem q_scaled_translated (z : ℂ) (ell r : ℕ) (positive : 0 < ell) :
    q ((ell : ℂ) * ((z + r) / ell)) = q z := by
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (Nat.ne_of_gt positive)
  have arg : (ell : ℂ) * ((z + r) / ell) = z + r := by
    field_simp [ellNonzero]
  rw [arg]
  exact Cryptopals.SEAEtaTranslation.qParam_one_nat_shift z r

theorem q_translated_power (z : ℂ) (ell r : ℕ) (positive : 0 < ell) :
    (q ((z + r) / ell))^ell = q z := by
  rw [← q_scaled]
  exact q_scaled_translated z ell r positive

theorem translated_upper (z : ℂ) (ell r : ℕ) (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet) :
    (z + r) / ell ∈ UpperHalfPlane.upperHalfPlaneSet := by
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (Nat.ne_of_gt positive)
  have arg : (ell : ℂ) * ((z + r) / ell) = z + r := by
    field_simp [ellNonzero]
  have scaledIm :
      (ell : ℝ) * ((z + r) / ell).im = z.im := by
    have imEq := congrArg Complex.im arg
    simpa [Complex.mul_im] using imEq
  have ellPositive : (0 : ℝ) < ell := by exact_mod_cast positive
  change 0 < z.im at upper
  change 0 < ((z + r) / ell).im
  by_contra notPositive
  have nonpos := le_of_not_gt notPositive
  have productNonpos := mul_nonpos_of_nonneg_of_nonpos ellPositive.le nonpos
  linarith

/-- The complete ordinary translated quotient is an analytic
root-of-unity twist of the same Euler ratio; no formal-series evaluation
assumption is used. -/
theorem analytic_ordinary_conjugate (z : ℂ) (ell r : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet) :
    Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
        ell (Cryptopals.SEAEtaParameters.sourceS ell) *
      (root ell) ^ (r * Cryptopals.SEAEtaParameters.sourceV ell) *
      (q (z / ell)) ^ Cryptopals.SEAEtaParameters.sourceV ell =
    (eulerFunction ((root ell)^r * q (z / ell)) /
      eulerFunction (q z)) ^
      (2 * Cryptopals.SEAEtaParameters.sourceS ell) := by
  have upperTranslated := translated_upper z ell r positive upper
  have identity := Cryptopals.SEAEtaAnalyticPole.analytic_quotient_pole
    ((z + r) / ell) ell positive upperTranslated
  rw [q_translated z ell r positive] at identity
  have powered : ((root ell)^r * q (z / ell))^ell = q z := by
    rw [← q_translated z ell r positive]
    exact q_translated_power z ell r positive
  rw [powered, mul_pow] at identity
  rw [← pow_mul (root ell) r (Cryptopals.SEAEtaParameters.sourceV ell)] at identity
  simpa only [mul_assoc] using identity

/-- A convergent-series form of the entire ordinary conjugate. This
exhibits the exact analytic coefficients that the finite formal filter
retains. -/
theorem analytic_ordinary_conjugate_tsum (z : ℂ) (ell r : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet) :
    Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
        ell (Cryptopals.SEAEtaParameters.sourceS ell) *
      (root ell) ^ (r * Cryptopals.SEAEtaParameters.sourceV ell) *
      (q (z / ell)) ^ Cryptopals.SEAEtaParameters.sourceV ell =
    ((∑' n : ℕ, (PowerSeries.pentagonalSeries ℂ).coeff n *
        ((root ell)^r * q (z / ell))^n) /
      (∑' n : ℕ, (PowerSeries.pentagonalSeries ℂ).coeff n * (q z)^n)) ^
      (2 * Cryptopals.SEAEtaParameters.sourceS ell) := by
  rw [analytic_ordinary_conjugate z ell r positive upper]
  rfl

/-- The exceptional Fricke conjugate is the scaled reciprocal of the
same Euler ratio. This matches the separate reciprocal row in the finite
generator at the level of analytic values. -/
theorem analytic_exceptional_conjugate (z : ℂ) (ell : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet) :
    Cryptopals.SEAEtaFricke.analyticEtaQuotient
        (-1 / ((ell : ℂ) * z)) ell
        (Cryptopals.SEAEtaParameters.sourceS ell) *
      (eulerFunction (q z) / eulerFunction ((q z)^ell)) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell) =
    (ell : ℂ) ^ Cryptopals.SEAEtaParameters.sourceS ell *
      (q z) ^ Cryptopals.SEAEtaParameters.sourceV ell := by
  let s := Cryptopals.SEAEtaParameters.sourceS ell
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  let f := Cryptopals.SEAEtaFricke.analyticEtaQuotient z ell s
  have scaled := Cryptopals.SEAEtaFricke.scaled_upper z ell positive upper
  have fNonzero : f ≠ 0 := by
    exact pow_ne_zero _ (div_ne_zero
      (ModularForm.eta_ne_zero upper) (ModularForm.eta_ne_zero scaled))
  have fricke := Cryptopals.SEAEtaFricke.analytic_eta_quotient_fricke
    z ell s positive upper
  have pole := Cryptopals.SEAEtaAnalyticPole.analytic_quotient_pole
    z ell positive upper
  change _ * _ = (ell : ℂ)^s * (q z)^v
  rw [fricke]
  change ((ell : ℂ)^s / f) *
      (eulerFunction (q z) / eulerFunction ((q z)^ell))^(2*s) =
    (ell : ℂ)^s * (q z)^v
  rw [← pole]
  field_simp [fNonzero]
  simp only [f, s, v]

/-- Ordinary translated conjugates at every Newton power, with exactly
the source's `i*v` pole and root-of-unity exponents. -/
theorem analytic_ordinary_power (z : ℂ) (ell r i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet) :
    (Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
        ell (Cryptopals.SEAEtaParameters.sourceS ell))^i *
      (root ell) ^ (r * (i * Cryptopals.SEAEtaParameters.sourceV ell)) *
      (q (z / ell)) ^ (i * Cryptopals.SEAEtaParameters.sourceV ell) =
    (eulerFunction ((root ell)^r * q (z / ell)) /
      eulerFunction (q z)) ^
      (2 * Cryptopals.SEAEtaParameters.sourceS ell * i) := by
  have base := analytic_ordinary_conjugate z ell r positive upper
  have powered := congrArg (fun value : ℂ => value^i) base
  simp only [mul_pow, ← pow_mul] at powered
  convert powered using 1; congr 1 <;> ring

/-- The exceptional conjugate's `i`-th power has the source's exact
`ell^(s*i)` multiplier and the same integral pole bookkeeping. -/
theorem analytic_exceptional_power (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet) :
    (Cryptopals.SEAEtaFricke.analyticEtaQuotient
        (-1 / ((ell : ℂ) * z)) ell
        (Cryptopals.SEAEtaParameters.sourceS ell))^i *
      (eulerFunction (q z) / eulerFunction ((q z)^ell)) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell * i) =
    (ell : ℂ) ^ (Cryptopals.SEAEtaParameters.sourceS ell * i) *
      (q z) ^ (Cryptopals.SEAEtaParameters.sourceV ell * i) := by
  have base := analytic_exceptional_conjugate z ell positive upper
  have powered := congrArg (fun value : ℂ => value^i) base
  simp only [mul_pow, ← pow_mul] at powered
  convert powered using 1

end Cryptopals.SEAEtaAnalyticConjugates
