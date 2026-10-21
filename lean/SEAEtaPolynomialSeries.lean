import SEAEtaResidualSeries
import SEAEtaJTriangular
import SEAEtaJAnalytic
import SEAEtaJExtraction
import Mathlib.Tactic

/-! Analytic evaluation of the finite polynomial-cell array used by the
descending `j` extraction. The key step is a coefficient shift compatible
with the source's low-first power streams. -/
namespace Cryptopals.SEAEtaPolynomialSeries

open SEAEtaAnalyticEvaluation SEAEtaPowerStreams
open SEAEtaFormalUnit SEAEtaFormalLaurent SEAEtaJUnit SEAEtaPhase
open SEAEtaAnalyticExpansion
open UpperHalfPlane hiding I

noncomputable def shifted (a : ℕ → ℂ) (k n : ℕ) : ℂ :=
  if k ≤ n then a (n-k) else 0

theorem shifted_abs_summable (a : ℕ → ℂ) (k : ℕ) (x : ℂ)
    (summable : Summable fun n => ‖a n * x^n‖) :
    Summable fun n => ‖shifted a k n * x^n‖ := by
  apply (summable_nat_add_iff k).mp
  convert summable.mul_left ‖x^k‖ using 1
  funext n
  have cancel : n + k - k = n := Nat.add_sub_cancel_right n k
  simp only [shifted, Nat.le_add_left, ↓reduceIte, cancel, pow_add, norm_mul]
  ring

theorem shifted_series_value (a : ℕ → ℂ) (k : ℕ) (x : ℂ)
    (summable : Summable fun n => ‖a n * x^n‖) :
    seriesValue (shifted a k) x = x^k * seriesValue a x := by
  have headZero : ∀ n < k, shifted a k n = 0 := by
    intro n hn
    simp [shifted, Nat.not_le.mpr hn]
  have hsum := (shifted_abs_summable a k x summable).of_norm
  rw [SEAEtaResidualSeries.series_value_shift_of_prefix_zero
    (shifted a k) k x hsum headZero]
  congr 1
  apply congrArg (fun b : ℕ → ℂ => seriesValue b x)
  funext n
  simp [shifted]

/-- The complete coefficient array of a finite polynomial in a normalized
Laurent unit, with degree recorded in descending order. -/
noncomputable def finitePolynomialCell (unit coefficients : ℕ → ℂ)
    (weight n : ℕ) : ℂ :=
  ∑ k ∈ Finset.range (weight+1),
    coefficients k * shifted (powerStream unit (weight-k)) k n

theorem finite_polynomial_series_value (unit coefficients : ℕ → ℂ)
    (weight : ℕ) (x : ℂ)
    (unitSummable : Summable fun n => ‖unit n * x^n‖) :
    seriesValue (finitePolynomialCell unit coefficients weight) x =
      ∑ k ∈ Finset.range (weight+1),
        coefficients k * x^k * (seriesValue unit x)^(weight-k) := by
  have summableTerm : ∀ k ∈ Finset.range (weight+1),
      Summable (fun n =>
        coefficients k * shifted (powerStream unit (weight-k)) k n * x^n) := by
    intro k _
    have h := (shifted_abs_summable (powerStream unit (weight-k)) k x
      (power_stream_abs_summable unit x unitSummable (weight-k))).of_norm
    convert h.mul_left (coefficients k) using 1
    funext n
    ring
  calc
    seriesValue (finitePolynomialCell unit coefficients weight) x =
        ∑' n, ∑ k ∈ Finset.range (weight+1),
          coefficients k * shifted (powerStream unit (weight-k)) k n * x^n := by
      unfold seriesValue finitePolynomialCell
      apply tsum_congr
      intro n
      rw [Finset.sum_mul]
    _ = ∑ k ∈ Finset.range (weight+1),
          ∑' n, coefficients k * shifted (powerStream unit (weight-k)) k n * x^n := by
      exact Summable.tsum_finsetSum summableTerm
    _ = ∑ k ∈ Finset.range (weight+1),
          coefficients k * x^k * (seriesValue unit x)^(weight-k) := by
      apply Finset.sum_congr rfl
      intro k _
      have h : (∑' n, coefficients k *
          shifted (powerStream unit (weight-k)) k n * x^n) =
          coefficients k * seriesValue
            (shifted (powerStream unit (weight-k)) k) x := by
        unfold seriesValue
        rw [← tsum_mul_left]
        apply tsum_congr
        intro n
        ring
      rw [h, shifted_series_value _ _ _
        (power_stream_abs_summable unit x unitSummable (weight-k)),
        series_value_power_stream _ _ unitSummable]
      ring

theorem finite_polynomial_abs_summable (unit coefficients : ℕ → ℂ)
    (weight : ℕ) (x : ℂ)
    (unitSummable : Summable fun n => ‖unit n * x^n‖) :
    Summable fun n => ‖finitePolynomialCell unit coefficients weight n * x^n‖ := by
  let term : ℕ → ℕ → ℝ := fun k n =>
    ‖coefficients k * shifted (powerStream unit (weight-k)) k n * x^n‖
  have each (k : ℕ) : Summable (term k) := by
    have h := (shifted_abs_summable (powerStream unit (weight-k)) k x
      (power_stream_abs_summable unit x unitSummable (weight-k))).mul_left
        ‖coefficients k‖
    convert h using 1
    funext n
    simp only [term, norm_mul, norm_pow]
    ring
  have major (s : Finset ℕ) : Summable fun n => ∑ k ∈ s, term k n := by
    induction s using Finset.induction_on with
    | empty => simp
    | @insert k s notMember ih =>
        simpa [Finset.sum_insert notMember] using (each k).add ih
  apply Summable.of_nonneg_of_le (fun _ => norm_nonneg _) (fun n => ?_)
    (major (Finset.range (weight+1)))
  unfold finitePolynomialCell
  rw [Finset.sum_mul]
  exact norm_sum_le _ _

theorem finite_polynomial_cell_eq_normalized (unit coefficients : ℕ → ℂ)
    (weight n : ℕ) (support : ∀ k, weight < k → coefficients k = 0) :
    finitePolynomialCell unit coefficients weight n =
      SEAEtaJTriangular.normalizedPolynomialCell unit coefficients weight n := by
  by_cases inside : n ≤ weight
  · have subset : Finset.range (n+1) ⊆ Finset.range (weight+1) :=
      Finset.range_mono (by omega)
    have remove :
        (∑ k ∈ Finset.range (n+1),
          coefficients k * shifted (powerStream unit (weight-k)) k n) =
        (∑ k ∈ Finset.range (weight+1),
          coefficients k * shifted (powerStream unit (weight-k)) k n) := by
      apply Finset.sum_subset subset
      intro k inLarge notSmall
      have beyond : n < k := by
        have : k ∉ Finset.range (n+1) := notSmall
        simp only [Finset.mem_range, not_lt] at this
        omega
      simp [shifted, Nat.not_le.mpr beyond]
    unfold finitePolynomialCell
    rw [← remove]
    unfold SEAEtaJTriangular.normalizedPolynomialCell
    apply Finset.sum_congr rfl
    intro k member
    have before : k ≤ n := Nat.lt_succ_iff.mp (Finset.mem_range.mp member)
    simp [shifted, before]

  · have subset : Finset.range (weight+1) ⊆ Finset.range (n+1) :=
      Finset.range_mono (by omega)
    have expand :
        (∑ k ∈ Finset.range (weight+1),
          coefficients k * powerStream unit (weight-k) (n-k)) =
        (∑ k ∈ Finset.range (n+1),
          coefficients k * powerStream unit (weight-k) (n-k)) := by
      apply Finset.sum_subset subset
      intro k inLarge notSmall
      have beyond : weight < k := by
        have : k ∉ Finset.range (weight+1) := notSmall
        simp only [Finset.mem_range, not_lt] at this
        omega
      simp [support k beyond]
    unfold SEAEtaJTriangular.normalizedPolynomialCell
    rw [← expand]
    unfold finitePolynomialCell
    apply Finset.sum_congr rfl
    intro k member
    have before : k ≤ n := by
      have : k ≤ weight := Nat.lt_succ_iff.mp (Finset.mem_range.mp member)
      omega
    simp [shifted, before]

/-- A supported normalized coefficient array evaluates to the finite
polynomial in `J` whenever the unit series evaluates to `x*J`. No division by
`x` is needed, so the identity also remains valid at the cusp parameter 0. -/
theorem normalized_polynomial_series_value (unit coefficients : ℕ → ℂ)
    (weight : ℕ) (x J : ℂ)
    (support : ∀ k, weight < k → coefficients k = 0)
    (unitSummable : Summable fun n => ‖unit n * x^n‖)
    (unitValue : seriesValue unit x = x * J) :
    seriesValue
      (SEAEtaJTriangular.normalizedPolynomialCell unit coefficients weight) x =
      x^weight * ∑ k ∈ Finset.range (weight+1), coefficients k * J^(weight-k) := by
  have cells : SEAEtaJTriangular.normalizedPolynomialCell unit coefficients weight =
      finitePolynomialCell unit coefficients weight := by
    funext n
    exact (finite_polynomial_cell_eq_normalized unit coefficients weight n support).symm
  rw [cells, finite_polynomial_series_value unit coefficients weight x unitSummable]
  rw [Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro k member
  have within : k ≤ weight := Nat.lt_succ_iff.mp (Finset.mem_range.mp member)
  rw [unitValue, mul_pow]
  have exponent : k + (weight-k) = weight := Nat.add_sub_of_le within
  calc
    coefficients k * x^k * (x^(weight-k) * J^(weight-k)) =
        coefficients k * (x^(k+(weight-k))) * J^(weight-k) := by
      rw [pow_add]
      ring
    _ = x^weight * (coefficients k * J^(weight-k)) := by
      rw [exponent]
      ring

theorem j_unit_abs_summable_local (z : ℍ)
    (inside : 2 * ‖q (z : ℂ)‖ < 1) :
    Summable fun n : ℕ => ‖jUnitCoefficient (R := ℂ) n * q (z : ℂ)^n‖ := by
  let x : ℂ := q (z : ℂ)
  have small : ‖x‖ < 1 := by
    dsimp [x] at inside ⊢
    linarith [norm_nonneg (q (z : ℂ))]
  have inverseSummable : Summable fun n : ℕ =>
      ‖inverseUnitCoefficient
        (powerStream (etaCoefficients (R := ℂ)) 24) n * x^n‖ := by
    simpa [formalPower] using
      (SEAEtaJAnalytic.eta24_manual_inverse_abs_summable_local x inside)
  change Summable fun n : ℕ =>
    ‖convolutionCoefficient
      (powerStream (e4Coefficient (R := ℂ)) 3)
      (inverseUnitCoefficient
        (powerStream (etaCoefficients (R := ℂ)) 24)) n * x^n‖
  exact convolution_abs_summable _ _ x
    (power_stream_abs_summable _ x
      (SEAEtaJAnalytic.e4_abs_summable_local x small) 3)
    inverseSummable

/-- The source's exact `j` unit and a supported descending coefficient row
evaluate to the corresponding finite analytic polynomial near the cusp. -/
theorem j_polynomial_series_value_local (coefficients : ℕ → ℂ)
    (weight : ℕ) (z : ℍ)
    (inside : 2 * ‖q (z : ℂ)‖ < 1)
    (support : ∀ k, weight < k → coefficients k = 0) :
    seriesValue
      (SEAEtaJTriangular.normalizedPolynomialCell
        (jUnitCoefficient (R := ℂ)) coefficients weight) (q (z : ℂ)) =
      q (z : ℂ)^weight *
        ∑ k ∈ Finset.range (weight+1),
          coefficients k * (SEAEtaJAnalytic.analyticJQuotient z)^(weight-k) := by
  exact normalized_polynomial_series_value _ _ weight _ _ support
    (j_unit_abs_summable_local z inside)
    (SEAEtaJAnalytic.j_unit_matches_analytic_quotient_local z inside)

/-- The coefficient row produced by the source-style descending extraction
has exactly the expected finite analytic polynomial value. -/
theorem extracted_j_polynomial_series_value_local (target : ℕ → ℂ)
    (weight : ℕ) (z : ℍ)
    (inside : 2 * ‖q (z : ℂ)‖ < 1) :
    seriesValue
      (SEAEtaJTriangular.normalizedPolynomialCell
        (jUnitCoefficient (R := ℂ))
        (SEAEtaJExtraction.extractedPrefix
          (jUnitCoefficient (R := ℂ)) target weight (weight+1)) weight)
      (q (z : ℂ)) =
      q (z : ℂ)^weight *
        ∑ k ∈ Finset.range (weight+1),
          SEAEtaJExtraction.extractedPrefix
            (jUnitCoefficient (R := ℂ)) target weight (weight+1) k *
            (SEAEtaJAnalytic.analyticJQuotient z)^(weight-k) := by
  apply j_polynomial_series_value_local _ weight z inside
  intro k beyond
  exact SEAEtaJExtraction.extracted_future_zero
    (jUnitCoefficient (R := ℂ)) target weight (weight+1) k (by omega)

theorem extracted_residual_prefix_zero (target : ℕ → ℂ)
    (weight : ℕ) :
    ∀ n ≤ weight,
      target n -
        SEAEtaJTriangular.normalizedPolynomialCell
          (jUnitCoefficient (R := ℂ))
          (SEAEtaJExtraction.extractedPrefix
            (jUnitCoefficient (R := ℂ)) target weight (weight+1)) weight n = 0 := by
  intro n within
  rw [SEAEtaJExtraction.extracted_all_pole_cells
    (jUnitCoefficient (R := ℂ)) target weight
    (SEAEtaJUnit.j_unit_constant (R := ℂ)) n within]
  ring

/-- The actual descending extractor removes the entire principal part of
any convergent target stream. The conclusion is the cusp-decay premise used
by level-one rigidity after the target stream is identified analytically. -/
theorem extracted_residual_tendsto_zero (target : ℕ → ℂ)
    (weight : ℕ) (x₀ : ℂ) (nonzero : x₀ ≠ 0)
    (targetSummable : Summable fun n => ‖target n * x₀^n‖)
    (unitSummable : Summable fun n =>
      ‖jUnitCoefficient (R := ℂ) n * x₀^n‖) :
    Filter.Tendsto (fun x : ℂ =>
      seriesValue (fun n => target n -
        SEAEtaJTriangular.normalizedPolynomialCell
          (jUnitCoefficient (R := ℂ))
          (SEAEtaJExtraction.extractedPrefix
            (jUnitCoefficient (R := ℂ)) target weight (weight+1)) weight n)
        x / x^weight)
      (nhdsWithin (0 : ℂ) {0}ᶜ) (nhds (0 : ℂ)) := by
  let coefficients := SEAEtaJExtraction.extractedPrefix
    (jUnitCoefficient (R := ℂ)) target weight (weight+1)
  let polynomial := SEAEtaJTriangular.normalizedPolynomialCell
    (jUnitCoefficient (R := ℂ)) coefficients weight
  have support : ∀ k, weight < k → coefficients k = 0 := by
    intro k beyond
    exact SEAEtaJExtraction.extracted_future_zero _ _ weight (weight+1) k (by omega)
  have cellEq : polynomial = finitePolynomialCell
      (jUnitCoefficient (R := ℂ)) coefficients weight := by
    funext n
    exact (finite_polynomial_cell_eq_normalized _ _ weight n support).symm
  have polynomialSummable : Summable fun n => ‖polynomial n * x₀^n‖ := by
    rw [cellEq]
    exact finite_polynomial_abs_summable
      (jUnitCoefficient (R := ℂ)) coefficients weight x₀ unitSummable
  have residualSummable : Summable fun n => ‖(target n-polynomial n)*x₀^n‖ := by
    apply Summable.of_nonneg_of_le (fun _ => norm_nonneg _) (fun n => ?_)
      (targetSummable.add polynomialSummable)
    rw [sub_mul]
    exact norm_sub_le _ _
  exact SEAEtaResidualSeries.pole_normalized_residual_tendsto_zero
    (fun n => target n-polynomial n) weight x₀ nonzero residualSummable
    (by simpa only [polynomial, coefficients] using
      (extracted_residual_prefix_zero target weight))

noncomputable def sourceWeight (ell i : ℕ) : ℕ :=
  i * SEAEtaParameters.sourceV ell / ell

noncomputable def sourceExtractedCoefficient (ell i : ℕ) : ℕ → ℂ :=
  SEAEtaJExtraction.extractedPrefix
    (jUnitCoefficient (R := ℂ))
    (SEAEtaAnalyticFiniteRow.completeCoefficient ell i)
    (sourceWeight ell i) (sourceWeight ell i+1)

noncomputable def sourceResidualCoefficient (ell i : ℕ) (n : ℕ) : ℂ :=
  SEAEtaAnalyticFiniteRow.completeCoefficient ell i n -
    SEAEtaJTriangular.normalizedPolynomialCell
      (jUnitCoefficient (R := ℂ))
      (sourceExtractedCoefficient ell i) (sourceWeight ell i) n

/-- The source's full ordinary-plus-Fricke coefficient stream, after its
actual descending `j` extraction, has a pole-normalized residual tending to
zero at the upper-half-plane cusp. The only analytic inputs are the proved
local convergence of the source trace and `j` unit. -/
theorem source_extracted_residual_cusp_decay (ell i : ℕ) [NeZero ell] :
    Filter.Tendsto (fun z : ℍ =>
      seriesValue (sourceResidualCoefficient ell i) (q (z : ℂ)) /
        (q (z : ℂ))^(sourceWeight ell i))
      UpperHalfPlane.atImInfty (nhds (0 : ℂ)) := by
  have positive : 0 < ell := Nat.pos_of_ne_zero (NeZero.ne ell)
  obtain ⟨z₀, near₀⟩ := (SEAEtaCuspGrowth.eventually_near_cusp ell positive).exists
  let x₀ : ℂ := q (z₀ : ℂ)
  have nonzero : x₀ ≠ 0 := SEAEtaAnalyticPowerSum.q_nonzero _
  have targetSummable : Summable fun n =>
      ‖SEAEtaAnalyticFiniteRow.completeCoefficient ell i n * x₀^n‖ :=
    SEAEtaCuspGrowth.complete_coefficient_abs_summable_local
      (z₀ : ℂ) ell i positive near₀
  have inside : 2 * ‖x₀‖ < 1 :=
    SEAEtaAnalyticPowerSum.cusp_bound_descends (z₀ : ℂ) ell positive near₀
  have unitSummable : Summable fun n =>
      ‖jUnitCoefficient (R := ℂ) n * x₀^n‖ :=
    j_unit_abs_summable_local z₀ inside
  have residual := extracted_residual_tendsto_zero
    (SEAEtaAnalyticFiniteRow.completeCoefficient ell i)
    (sourceWeight ell i) x₀ nonzero targetSummable unitSummable
  have qLimit : Filter.Tendsto (fun z : ℍ => q (z : ℂ))
      UpperHalfPlane.atImInfty (nhds (0 : ℂ)) := by
    simpa only [q] using
      (UpperHalfPlane.qParam_tendsto_atImInfty
        (show (0 : ℝ) < 1 by norm_num))
  have qPunctured : Filter.Tendsto (fun z : ℍ => q (z : ℂ))
      UpperHalfPlane.atImInfty (nhdsWithin (0 : ℂ) {0}ᶜ) := by
    apply tendsto_nhdsWithin_iff.mpr
    constructor
    · exact qLimit
    · filter_upwards [] with z
      exact SEAEtaAnalyticPowerSum.q_nonzero _
  convert residual.comp qPunctured using 1
  funext z
  rfl

end Cryptopals.SEAEtaPolynomialSeries
