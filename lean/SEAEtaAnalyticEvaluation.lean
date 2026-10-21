import SEAEtaAnalyticConjugates
import Mathlib.Analysis.Normed.Ring.InfiniteSum

/-! Evaluation of the source's low-first formal convolution as a convergent
complex Cauchy product. The absolute-summability hypotheses are explicit;
the later eta-specific step must establish them for the reciprocal and
powered streams on the unit disc. -/

namespace Cryptopals.SEAEtaAnalyticEvaluation

open Cryptopals.SEAEtaPhase
open Cryptopals.SEAEtaPowerStreams

noncomputable def seriesValue (coefficients : ℕ → ℂ) (x : ℂ) : ℂ :=
  ∑' n : ℕ, coefficients n * x^n

/-- The exact source convolution evaluates to the product of its two
series whenever both inputs converge absolutely at the chosen point. -/
theorem series_value_convolution (left right : ℕ → ℂ) (x : ℂ)
    (leftSummable : Summable fun n : ℕ => ‖left n * x^n‖)
    (rightSummable : Summable fun n : ℕ => ‖right n * x^n‖) :
    seriesValue (convolutionCoefficient left right) x =
      seriesValue left x * seriesValue right x := by
  have product :=
    tsum_mul_tsum_eq_tsum_sum_range_of_summable_norm
      leftSummable rightSummable
  change seriesValue left x * seriesValue right x =
      ∑' n : ℕ, ∑ k ∈ Finset.range (n+1),
        (left k * x^k) * (right (n-k) * x^(n-k)) at product
  rw [seriesValue, product]
  apply tsum_congr
  intro n
  change (∑ k ∈ Finset.range (n+1), left k * right (n-k)) * x^n = _
  rw [Finset.sum_mul]
  apply Finset.sum_congr rfl
  intro k hk
  have within : k ≤ n := Nat.lt_succ_iff.mp (Finset.mem_range.mp hk)
  have addSub : k + (n-k) = n := Nat.add_sub_of_le within
  calc
    left k * right (n-k) * x^n =
        left k * right (n-k) * (x^k * x^(n-k)) := by
      rw [← pow_add, addSub]
    _ = (left k * x^k) * (right (n-k) * x^(n-k)) := by ring

theorem weighted_convolution (left right : ℕ → ℂ) (x : ℂ) (n : ℕ) :
    convolutionCoefficient left right n * x^n =
      ∑ k ∈ Finset.range (n+1),
        (left k * x^k) * (right (n-k) * x^(n-k)) := by
  change (∑ k ∈ Finset.range (n+1), left k * right (n-k)) * x^n = _
  rw [Finset.sum_mul]
  apply Finset.sum_congr rfl
  intro k hk
  have within : k ≤ n := Nat.lt_succ_iff.mp (Finset.mem_range.mp hk)
  have addSub : k + (n-k) = n := Nat.add_sub_of_le within
  calc
    left k * right (n-k) * x^n =
        left k * right (n-k) * (x^k * x^(n-k)) := by
      rw [← pow_add, addSub]
    _ = (left k * x^k) * (right (n-k) * x^(n-k)) := by ring

theorem convolution_abs_summable (left right : ℕ → ℂ) (x : ℂ)
    (leftSummable : Summable fun n : ℕ => ‖left n * x^n‖)
    (rightSummable : Summable fun n : ℕ => ‖right n * x^n‖) :
    Summable fun n : ℕ => ‖convolutionCoefficient left right n * x^n‖ := by
  simpa only [← weighted_convolution left right x] using
    summable_norm_sum_mul_range_of_summable_norm
      leftSummable rightSummable

theorem power_stream_abs_summable (base : ℕ → ℂ) (x : ℂ)
    (baseSummable : Summable fun n : ℕ => ‖base n * x^n‖)
    (i : ℕ) :
    Summable fun n : ℕ => ‖powerStream base i n * x^n‖ := by
  induction i with
  | zero =>
      apply summable_of_ne_finset_zero (s := {0})
      intro n hn
      have nonzero : n ≠ 0 := by simpa using hn
      simp [powerStream, oneStream, nonzero]
  | succ i ih =>
      exact convolution_abs_summable (powerStream base i) base x ih baseSummable

theorem series_value_power_stream (base : ℕ → ℂ) (x : ℂ)
    (baseSummable : Summable fun n : ℕ => ‖base n * x^n‖)
    (i : ℕ) :
    seriesValue (powerStream base i) x = (seriesValue base x)^i := by
  induction i with
  | zero =>
      simp [seriesValue, powerStream, oneStream]
  | succ i ih =>
      change seriesValue (convolutionCoefficient (powerStream base i) base) x = _
      rw [series_value_convolution _ _ x
        (power_stream_abs_summable base x baseSummable i) baseSummable,
        ih, pow_succ]

private theorem sum_powers_two (n : ℕ) :
    (∑ j ∈ Finset.range n, (2 : ℝ)^j) = 2^n - 1 := by
  induction n with
  | zero => simp
  | succ n ih =>
      rw [Finset.sum_range_succ, ih, pow_succ]
      ring

/-- A coefficientwise unit bound yields a uniform exponential bound for
the exact manual inverse recurrence, without assuming any analytic inverse. -/
theorem inverse_unit_coefficient_norm_le (unit : ℕ → ℂ)
    (unitBound : ∀ n, ‖unit n‖ ≤ 1) (n : ℕ) :
    ‖inverseUnitCoefficient unit n‖ ≤ (2 : ℝ)^n := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    cases n with
    | zero => simp [inverseUnitCoefficient]
    | succ n =>
      rw [inverse_unit_coefficient_succ, norm_neg]
      calc
        ‖∑ j ∈ Finset.range (n+1),
            inverseUnitCoefficient unit j * unit (n+1-j)‖ ≤
            ∑ j ∈ Finset.range (n+1),
              ‖inverseUnitCoefficient unit j * unit (n+1-j)‖ :=
          norm_sum_le _ _
        _ ≤ ∑ j ∈ Finset.range (n+1), (2 : ℝ)^j := by
          apply Finset.sum_le_sum
          intro j hj
          calc
            ‖inverseUnitCoefficient unit j * unit (n+1-j)‖ ≤
                ‖inverseUnitCoefficient unit j‖ * ‖unit (n+1-j)‖ :=
              norm_mul_le _ _
            _ ≤ ‖inverseUnitCoefficient unit j‖ := by
              nlinarith [unitBound (n+1-j), norm_nonneg (inverseUnitCoefficient unit j)]
            _ ≤ (2 : ℝ)^j := ih j (by simpa using Finset.mem_range.mp hj)
        _ = 2^(n+1) - 1 := sum_powers_two (n+1)
        _ ≤ (2 : ℝ)^(n+1) := by linarith

/-- The source's manual inverse converges absolutely on a uniform disk
around the cusp when every input coefficient has norm at most one. -/
theorem inverse_unit_abs_summable_local (unit : ℕ → ℂ) (x : ℂ)
    (unitBound : ∀ n, ‖unit n‖ ≤ 1)
    (inside : 2 * ‖x‖ < 1) :
    Summable fun n : ℕ => ‖inverseUnitCoefficient unit n * x^n‖ := by
  apply (summable_geometric_of_lt_one
    (by positivity : 0 ≤ 2 * ‖x‖) inside).of_nonneg_of_le
      (fun n => norm_nonneg _)
  intro n
  calc
    ‖inverseUnitCoefficient unit n * x^n‖ ≤
        ‖inverseUnitCoefficient unit n‖ * ‖x‖^n := by
      simpa only [norm_pow] using norm_mul_le
        (inverseUnitCoefficient unit n) (x^n)
    _ ≤ (2 : ℝ)^n * ‖x‖^n :=
      mul_le_mul_of_nonneg_right
        (inverse_unit_coefficient_norm_le unit unitBound n) (by positivity)
    _ = (2 * ‖x‖)^n := by rw [mul_pow]

/-- The source's recursive unit inverse has the expected analytic value
whenever its own coefficient series is absolutely summable. This explicitly
isolates the convergence obligation for the substituted Euler denominator. -/
theorem inverse_unit_value (unit : ℕ → ℂ) (x : ℂ)
    (constant : unit 0 = 1)
    (unitSummable : Summable fun n : ℕ => ‖unit n * x^n‖)
    (inverseSummable : Summable fun n : ℕ =>
      ‖inverseUnitCoefficient unit n * x^n‖) :
    seriesValue (inverseUnitCoefficient unit) x =
      (seriesValue unit x)⁻¹ := by
  have valueOne :
      seriesValue (convolutionCoefficient unit
        (inverseUnitCoefficient unit)) x = 1 := by
    unfold seriesValue
    simp only [inverse_unit_convolution_right unit constant]
    simp
  have product := series_value_convolution unit
    (inverseUnitCoefficient unit) x unitSummable inverseSummable
  rw [valueOne] at product
  have nonzero : seriesValue unit x ≠ 0 := by
    intro hz
    rw [hz, zero_mul] at product
    exact one_ne_zero product
  have hmul : seriesValue unit x *
      seriesValue (inverseUnitCoefficient unit) x = 1 := product.symm
  calc
    seriesValue (inverseUnitCoefficient unit) x =
        (seriesValue unit x)⁻¹ *
          (seriesValue unit x *
            seriesValue (inverseUnitCoefficient unit) x) := by
      rw [← mul_assoc, inv_mul_cancel₀ nonzero, one_mul]
    _ = (seriesValue unit x)⁻¹ := by rw [hmul, mul_one]

/-- The same conditional evaluation holds for every source power of the
manual inverse, including the exceptional SEA conjugate power. -/
theorem inverse_power_value (unit : ℕ → ℂ) (x : ℂ)
    (constant : unit 0 = 1)
    (unitSummable : Summable fun n : ℕ => ‖unit n * x^n‖)
    (inverseSummable : Summable fun n : ℕ =>
      ‖inverseUnitCoefficient unit n * x^n‖) (i : ℕ) :
    seriesValue (powerStream (inverseUnitCoefficient unit) i) x =
      ((seriesValue unit x)⁻¹)^i := by
  rw [series_value_power_stream _ _ inverseSummable i,
    inverse_unit_value unit x constant unitSummable inverseSummable]

theorem euler_coeff_norm_le_one (n : ℕ) :
    ‖(PowerSeries.pentagonalSeries ℂ).coeff n‖ ≤ 1 := by
  by_cases hn : n ∈ Set.range pentagonal
  · obtain ⟨k, rfl⟩ := hn
    rw [PowerSeries.coeff_pentagonalSeries_pentagonal, Int.coe_negOnePow]
    simp
  · simp [PowerSeries.coeff_pentagonalSeries_eq_zero ℂ hn]

/-- The source's formal substitution does not enlarge any Euler
coefficient: it only inserts zero cells between the original cells. -/
theorem substituted_coeff_norm_le_one (ell n : ℕ) (positive : 0 < ell) :
    ‖Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
      (R := ℂ) ell n‖ ≤ 1 := by
  have nonzero : ell ≠ 0 := Nat.ne_of_gt positive
  rw [Cryptopals.SEAEtaFormalUnit.substitutedCoefficients,
    Cryptopals.SEAEtaFormalUnit.substitutedSeries,
    PowerSeries.coeff_subst_X_pow nonzero]
  by_cases divisible : ell ∣ n
  · simpa [divisible] using euler_coeff_norm_le_one (n / ell)
  · simp [divisible]

theorem substituted_inverse_abs_summable_local (ell : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    Summable fun n : ℕ =>
      ‖Cryptopals.SEAEtaFormalUnit.inverseSubstituted
        (R := ℂ) ell n * x^n‖ := by
  exact inverse_unit_abs_summable_local _ x
    (fun n => substituted_coeff_norm_le_one ell n positive) inside

theorem substituted_abs_summable_local (ell : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    Summable fun n : ℕ =>
      ‖Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
        (R := ℂ) ell n * x^n‖ := by
  have small : ‖x‖ < 1 := by
    have nonnegative := norm_nonneg x
    linarith
  apply (summable_geometric_of_lt_one (norm_nonneg x) small).of_nonneg_of_le
    (fun n => norm_nonneg _)
  intro n
  calc
    ‖Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
        (R := ℂ) ell n * x^n‖ ≤
        ‖Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
          (R := ℂ) ell n‖ * ‖x‖^n := by
      simpa only [norm_pow] using norm_mul_le
        (Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
          (R := ℂ) ell n) (x^n)
    _ ≤ 1 * ‖x‖^n :=
      mul_le_mul_of_nonneg_right
        (substituted_coeff_norm_le_one ell n positive) (by positivity)
    _ = ‖x‖^n := by ring

private def multiplesEquiv (ell : ℕ) (positive : 0 < ell) :
    ℕ ≃ {n : ℕ // ell ∣ n} where
  toFun k := ⟨ell * k, Nat.dvd_mul_right ell k⟩
  invFun n := n.1 / ell
  left_inv k := Nat.mul_div_cancel_left k positive
  right_inv n := by
    apply Subtype.ext
    exact Nat.mul_div_cancel' n.2

/-- The source's formal insertion of `ell-1` zero coefficients has exactly
the analytic value `E(x^ell)`, with no approximation or finite truncation. -/
theorem substituted_value_euler (ell : ℕ) (positive : 0 < ell)
    (x : ℂ) :
    seriesValue (Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
      (R := ℂ) ell) x = eulerFunction (x^ell) := by
  let f : ℕ → ℂ := fun n =>
    Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
      (R := ℂ) ell n * x^n
  have support : Function.support f ⊆ {n : ℕ | ell ∣ n} := by
    intro n hn
    by_contra notDivisible
    have notDvd : ¬ ell ∣ n := notDivisible
    have zeroCoeff :
        Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
          (R := ℂ) ell n = 0 := by
      rw [Cryptopals.SEAEtaFormalUnit.substitutedCoefficients,
        Cryptopals.SEAEtaFormalUnit.substitutedSeries,
        PowerSeries.coeff_subst_X_pow (Nat.ne_of_gt positive)]
      simp [notDvd]
    exact hn (by simp [f, zeroCoeff])
  let e := multiplesEquiv ell positive
  calc
    seriesValue (Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
        (R := ℂ) ell) x = ∑' n : ℕ, f n := rfl
    _ = ∑' n : {n : ℕ // ell ∣ n}, f n.1 :=
      (tsum_subtype_eq_of_support_subset support).symm
    _ = ∑' k : ℕ, f (e k).1 :=
      (e.tsum_eq (fun n => f n.1)).symm
    _ = ∑' k : ℕ,
        (PowerSeries.pentagonalSeries ℂ).coeff k * (x^ell)^k := by
      apply tsum_congr
      intro k
      change Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
        (R := ℂ) ell (ell*k) * x^(ell*k) = _
      rw [Cryptopals.SEAEtaFormalUnit.substitutedCoefficients,
        Cryptopals.SEAEtaFormalUnit.substitutedSeries,
        PowerSeries.coeff_subst_X_pow (Nat.ne_of_gt positive)]
      simp [Nat.mul_div_cancel_left k positive, pow_mul]
    _ = eulerFunction (x^ell) := rfl

/-- The actual source denominator inverse is now identified with its
analytic reciprocal on a nonempty disk, with no convergence premise left. -/
theorem substituted_inverse_value_local (ell : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    seriesValue (Cryptopals.SEAEtaFormalUnit.inverseSubstituted
      (R := ℂ) ell) x =
      (seriesValue (Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
        (R := ℂ) ell) x)⁻¹ := by
  exact inverse_unit_value _ x
    (Cryptopals.SEAEtaFormalUnit.substituted_constant ell positive)
    (substituted_abs_summable_local ell positive x inside)
    (substituted_inverse_abs_summable_local ell positive x inside)

theorem substituted_inverse_power_value_local (ell : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) (i : ℕ) :
    seriesValue (powerStream
      (Cryptopals.SEAEtaFormalUnit.inverseSubstituted (R := ℂ) ell) i) x =
      ((seriesValue (Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
        (R := ℂ) ell) x)⁻¹)^i := by
  exact inverse_power_value _ x
    (Cryptopals.SEAEtaFormalUnit.substituted_constant ell positive)
    (substituted_abs_summable_local ell positive x inside)
    (substituted_inverse_abs_summable_local ell positive x inside) i

/-- The actual pentagonal coefficient stream converges absolutely
throughout the complex unit disc. -/
theorem euler_coeff_abs_summable (x : ℂ) (inside : ‖x‖ < 1) :
    Summable fun n : ℕ =>
      ‖(PowerSeries.pentagonalSeries ℂ).coeff n * x^n‖ := by
  apply (summable_geometric_of_lt_one (norm_nonneg x) inside).of_nonneg_of_le
    (fun n => norm_nonneg _)
  intro n
  by_cases hn : n ∈ Set.range pentagonal
  · obtain ⟨k, rfl⟩ := hn
    rw [PowerSeries.coeff_pentagonalSeries_pentagonal, Int.coe_negOnePow]
    grw [norm_mul_le, norm_pow_le, norm_pow_le]
    simp
  · simp [PowerSeries.coeff_pentagonalSeries_eq_zero ℂ hn]

/-- Every formal Euler power produced by the source recurrence evaluates
to the corresponding power of Mathlib's convergent Euler function. -/
theorem euler_formal_power_value (x : ℂ) (inside : ‖x‖ < 1) (i : ℕ) :
    seriesValue (fun n => PowerSeries.coeff n
      ((PowerSeries.pentagonalSeries ℂ)^i)) x =
        (eulerFunction x)^i := by
  let base : ℕ → ℂ := fun n => (PowerSeries.pentagonalSeries ℂ).coeff n
  have formalBase :
      Cryptopals.SEAEtaFormalLaurent.formalPower base =
        PowerSeries.pentagonalSeries ℂ := by
    ext n
    simp [Cryptopals.SEAEtaFormalLaurent.formalPower, base]
  have coeffPower (n : ℕ) :
      (powerStream base i) n =
        PowerSeries.coeff n ((PowerSeries.pentagonalSeries ℂ)^i) := by
    rw [power_stream_coefficient, formalBase]
  have baseValue : seriesValue base x = eulerFunction x := by rfl
  simpa only [← coeffPower, baseValue] using
    series_value_power_stream base x
      (euler_coeff_abs_summable x inside) i

/-- Every coefficient of the source's formal eta quotient is the exact
low-first convolution of its Euler numerator and recursive denominator
inverse. -/
theorem formal_quotient_coefficient_convolution (ell n : ℕ) :
    PowerSeries.coeff n
      (Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) =
      convolutionCoefficient
        (Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := ℂ))
        (Cryptopals.SEAEtaFormalUnit.inverseSubstituted (R := ℂ) ell) n := by
  have etaFormal :
      Cryptopals.SEAEtaFormalLaurent.formalPower
        (Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := ℂ)) =
          PowerSeries.pentagonalSeries ℂ := by
    ext k
    simp [Cryptopals.SEAEtaFormalLaurent.formalPower,
      Cryptopals.SEAEtaFormalUnit.etaCoefficients]
  rw [Cryptopals.SEAEtaFormalUnit.formalQuotient, ← etaFormal]
  exact Cryptopals.SEAEtaFormalLaurent.power_product_coefficient _ _ _

/-- The complete source quotient has its analytic ratio value near the
cusp; only the identification of the denominator sum with `E(x^ell)`
remains for the full eta quotient. -/
theorem formal_quotient_value_local (ell : ℕ) (positive : 0 < ell)
    (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    seriesValue (fun n => PowerSeries.coeff n
      (Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell)) x =
        eulerFunction x *
          (seriesValue
            (Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
              (R := ℂ) ell) x)⁻¹ := by
  have small : ‖x‖ < 1 := by
    have nonnegative := norm_nonneg x
    linarith
  have coefficient (n : ℕ) := formal_quotient_coefficient_convolution ell n
  simp_rw [coefficient]
  change seriesValue
    (convolutionCoefficient
      (Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := ℂ))
      (Cryptopals.SEAEtaFormalUnit.inverseSubstituted (R := ℂ) ell)) x = _
  have etaSummable : Summable fun n : ℕ =>
      ‖Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := ℂ) n * x^n‖ := by
    simpa only [Cryptopals.SEAEtaFormalUnit.etaCoefficients] using
      euler_coeff_abs_summable x small
  rw [series_value_convolution _ _ x etaSummable
    (substituted_inverse_abs_summable_local ell positive x inside)]
  rw [substituted_inverse_value_local ell positive x inside]
  rfl

/-- All Newton powers of the complete source eta-quotient row evaluate
to the corresponding analytic ratio powers on the same cusp disk. -/
theorem formal_quotient_power_value_local (ell : ℕ) (positive : 0 < ell)
    (x : ℂ) (inside : 2 * ‖x‖ < 1) (i : ℕ) :
    seriesValue (fun n => PowerSeries.coeff n
      ((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell)^i)) x =
        (eulerFunction x *
          (seriesValue
            (Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
              (R := ℂ) ell) x)⁻¹)^i := by
  let base : ℕ → ℂ := fun n => PowerSeries.coeff n
    (Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell)
  have small : ‖x‖ < 1 := by
    have nonnegative := norm_nonneg x
    linarith
  have etaSummable : Summable fun n : ℕ =>
      ‖Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := ℂ) n * x^n‖ := by
    simpa only [Cryptopals.SEAEtaFormalUnit.etaCoefficients] using
      euler_coeff_abs_summable x small
  have baseSummable : Summable fun n : ℕ => ‖base n * x^n‖ := by
    have convolutionSummable := convolution_abs_summable
      (Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := ℂ))
      (Cryptopals.SEAEtaFormalUnit.inverseSubstituted (R := ℂ) ell)
      x etaSummable
      (substituted_inverse_abs_summable_local ell positive x inside)
    convert convolutionSummable using 1
    funext n
    exact congrArg (fun value : ℂ => ‖value * x^n‖)
      (formal_quotient_coefficient_convolution ell n)
  have formalBase : Cryptopals.SEAEtaFormalLaurent.formalPower base =
      Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell := by
    ext n
    simp [Cryptopals.SEAEtaFormalLaurent.formalPower, base]
  have coeffPower (n : ℕ) :
      powerStream base i n = PowerSeries.coeff n
        ((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell)^i) := by
    rw [power_stream_coefficient, formalBase]
  have baseValue : seriesValue base x =
      eulerFunction x *
        (seriesValue
          (Cryptopals.SEAEtaFormalUnit.substitutedCoefficients
            (R := ℂ) ell) x)⁻¹ :=
    formal_quotient_value_local ell positive x inside
  simpa only [← coeffPower, baseValue] using
    series_value_power_stream base x baseSummable i

/-- The evaluated host quotient is the exact Euler ratio appearing in the
analytic eta pole-shift identity, on the proved cusp disk. -/
theorem formal_quotient_euler_ratio_local (ell : ℕ) (positive : 0 < ell)
    (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    seriesValue (fun n => PowerSeries.coeff n
      (Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell)) x =
        eulerFunction x / eulerFunction (x^ell) := by
  rw [formal_quotient_value_local ell positive x inside,
    substituted_value_euler ell positive x]
  rfl

theorem formal_quotient_power_euler_ratio_local (ell : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) (i : ℕ) :
    seriesValue (fun n => PowerSeries.coeff n
      ((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell)^i)) x =
        (eulerFunction x / eulerFunction (x^ell))^i := by
  rw [formal_quotient_power_value_local ell positive x inside i,
    substituted_value_euler ell positive x]
  rfl

/-- The complete source-generated eta unit and the analytic eta quotient
agree after the exact source pole shift at upper-half-plane arguments
satisfying the explicit cusp bound. -/
theorem source_unit_matches_analytic_eta_local (z : ℂ) (ell : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖Cryptopals.SEAEtaAnalyticExpansion.q z‖ < 1) :
    seriesValue (fun n => PowerSeries.coeff n
      ((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell)))
        (Cryptopals.SEAEtaAnalyticExpansion.q z) =
      Cryptopals.SEAEtaFricke.analyticEtaQuotient z ell
        (Cryptopals.SEAEtaParameters.sourceS ell) *
      (Cryptopals.SEAEtaAnalyticExpansion.q z) ^
        Cryptopals.SEAEtaParameters.sourceV ell := by
  rw [formal_quotient_power_euler_ratio_local ell positive _ nearCusp]
  exact (Cryptopals.SEAEtaAnalyticPole.analytic_quotient_pole
    z ell positive upper).symm

end Cryptopals.SEAEtaAnalyticEvaluation
