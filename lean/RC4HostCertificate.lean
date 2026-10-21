import RC4SampledRecovery
import RC4CorrelationBudget

/-! Exact integer host certificate linked to the 17-run RC4 model. -/
namespace Cryptopals.RC4HostCertificate

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4SampleHist

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

def hostCertified {n : Nat} (runs : Fin 17 → Fin n → Key)
    (cookie : Fin 30 → Byte) (numerator denominator : Nat) : Prop :=
  ∀ position : Fin 30,
    ∀ candidate ≠ RC4UniformJoint.recoveredByte runs cookie position,
      (RC4Correlation.score (cookieCipherCounts runs cookie position)
        (calibrationCounts runs (alignment position)) candidate : ℝ) *
          denominator + 4 * numerator * n ^ 2 <
      (RC4Correlation.score (cookieCipherCounts runs cookie position)
        (calibrationCounts runs (alignment position))
        (RC4UniformJoint.recoveredByte runs cookie position) : ℝ) *
          denominator

theorem host_certified_implies_joint_certified
    {n : Nat} (runs : Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (numerator denominator : Nat) (n_positive : 0 < n)
    (denominator_positive : 0 < denominator)
    (certified : hostCertified runs cookie numerator denominator) :
    RC4CorrelationJoint.certifiedOutput
      (fun _ position => cookieCounts runs position)
      (fun _ index => calibrationCounts runs index)
      alignment (fun _ position => RC4UniformJoint.recoveredByte runs cookie position)
      cookie n ((numerator : ℝ) / denominator) () := by
  intro position candidate different
  have margin := RC4CorrelationSampling.integer_margin_implies_observed_margin
    (cookieCipherCounts runs cookie position)
    (calibrationCounts runs (alignment position)) n numerator denominator
    (RC4UniformJoint.recoveredByte runs cookie position) candidate
    n_positive denominator_positive
    (certified position candidate different)
  have counts_eq : cookieCipherCounts runs cookie position =
      fun value => cookieCounts runs position (value ^^^ cookie position) := by
    funext value
    exact cookie_cipher_counts_shift runs cookie position value
  rw [counts_eq] at margin
  exact margin

/-- The concrete 17-run integer-score certificate has a `2^-128`
    false-certification bound under independent uniform fresh keys. No
    population gap is assumed; no-certificate exhaustion remains separate. -/
theorem host_false_certificate_rational_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (numerator denominator : Nat)
    (n_positive : 0 < n) (denominator_positive : 0 < denominator)
    (radius_guard : 71 * denominator ^ 2 ≤ n * numerator ^ 2)
    (run_independent : ∀ run,
      iIndepFun (RC4SampledRecovery.runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i < n,
      Measurable (RC4SampledRecovery.runKey runs run i))
    (run_uniform : ∀ run, ∀ i < n, ∀ key : Key,
      μ.real {outcome |
        RC4SampledRecovery.runKey runs run i outcome = key} =
          1 / (Fintype.card Key : ℝ)) :
    μ.real {outcome | hostCertified (runs outcome) cookie numerator denominator ∧
      RC4UniformJoint.wrongCookie (runs outcome) cookie} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  let selected : Ω → Fin 30 → Byte :=
    fun outcome position => RC4UniformJoint.recoveredByte (runs outcome) cookie position
  have bound := RC4SampledRecovery.uniform_17_run_false_certificate_rational_128
    μ runs cookie selected numerator denominator n_positive denominator_positive
    radius_guard run_independent run_measurable run_uniform
  exact (measureReal_mono (by
    intro outcome ⟨certified, wrong⟩
    exact ⟨host_certified_implies_joint_certified (runs outcome) cookie
      numerator denominator n_positive denominator_positive certified, wrong⟩)
    (by finiteness)).trans bound

/-- When all 8,192 sampled bins are accurate and the actual z16/z32
    correlation gap exceeds eight radii, the finite host run certifies every
    byte. This is the missing deterministic exhaustion half. -/
theorem no_bad_bin_implies_host_certified
    {Ω : Type*} (runs : Ω → Fin 17 → Fin n → Key)
    (cookie : Fin 30 → Byte) (outcome : Ω)
    (numerator denominator : Nat) (gap : ℝ)
    (n_positive : 0 < n) (denominator_positive : 0 < denominator)
    (population_gap : ∀ index delta, delta ≠ 0 →
      gap ≤ RC4Correlation.populationScore
        (RC4UniformJoint.distribution index) 0 -
          RC4Correlation.populationScore
            (RC4UniformJoint.distribution index) delta)
    (large_gap : 8 * ((numerator : ℝ) / denominator) < gap)
    (good : ¬ RC4CorrelationJoint.badBin
      (fun outcome position => cookieCounts (runs outcome) position)
      (fun outcome index => calibrationCounts (runs outcome) index)
      RC4UniformJoint.distribution alignment n
      ((numerator : ℝ) / denominator) outcome) :
    hostCertified (runs outcome) cookie numerator denominator := by
  have close (index : RC4CorrelationJoint.HistogramIndex) (value : Byte) :
      |RC4CorrelationJoint.empirical
          (fun outcome position => cookieCounts (runs outcome) position)
          (fun outcome calibration => calibrationCounts (runs outcome) calibration)
          n outcome index value -
        RC4CorrelationJoint.population RC4UniformJoint.distribution alignment
          index value| ≤ (numerator : ℝ) / denominator := by
    apply le_of_not_gt
    intro too_far
    exact good ⟨(index, value), too_far⟩
  intro position candidate different
  have counts_close : ∀ value,
      |RC4CorrelationSampling.frequency (cookieCounts (runs outcome) position)
          n value - RC4UniformJoint.distribution (alignment position) value| ≤
        (numerator : ℝ) / denominator := by
    intro value
    simpa [RC4CorrelationJoint.empirical, RC4CorrelationJoint.population] using
      close (.inl position) value
  have calibration_close : ∀ value,
      |RC4CorrelationSampling.frequency
          (calibrationCounts (runs outcome) (alignment position)) n value -
        RC4UniformJoint.distribution (alignment position) value| ≤
        (numerator : ℝ) / denominator := by
    intro value
    simpa [RC4CorrelationJoint.empirical, RC4CorrelationJoint.population] using
      close (.inr (alignment position)) value
  have h := RC4CorrelationSampling.integer_winner_certified_of_bin_accuracy
    (RC4UniformJoint.distribution (alignment position))
    (cookieCounts (runs outcome) position)
    (calibrationCounts (runs outcome) (alignment position))
    n numerator denominator (cookie position) n_positive denominator_positive
    (calibration_counts_sum (runs outcome) (alignment position))
    (RC4UniformJoint.distribution_nonnegative (alignment position))
    (RC4UniformJoint.distribution_normalized (alignment position))
    counts_close calibration_close gap (population_gap (alignment position))
    large_gap
  have counts_eq : cookieCipherCounts (runs outcome) cookie position =
      fun value => cookieCounts (runs outcome) position
        (value ^^^ cookie position) := by
    funext value
    exact cookie_cipher_counts_shift (runs outcome) cookie position value
  change candidate ≠ RC4Correlation.winner
    (cookieCipherCounts (runs outcome) cookie position)
    (calibrationCounts (runs outcome) (alignment position)) at different
  rw [counts_eq] at different
  have margin := h candidate different
  change (RC4Correlation.score
    (cookieCipherCounts (runs outcome) cookie position)
    (calibrationCounts (runs outcome) (alignment position)) candidate : ℝ) *
      denominator + 4 * numerator * n ^ 2 <
    (RC4Correlation.score
      (cookieCipherCounts (runs outcome) cookie position)
      (calibrationCounts (runs outcome) (alignment position))
      (RC4UniformJoint.recoveredByte (runs outcome) cookie position) : ℝ) *
        denominator
  unfold RC4UniformJoint.recoveredByte
  rw [counts_eq]
  exact margin

/-- One finite 17-run experiment either certifies the correct 30-byte
    cookie or enters the same `2^-128` bad-bin event. The explicit actual-key
    population-gap premise remains to be established for RC4. -/
theorem host_total_failure_rational_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (numerator denominator : Nat) (gap : ℝ)
    (n_positive : 0 < n) (denominator_positive : 0 < denominator)
    (radius_guard : 71 * denominator ^ 2 ≤ n * numerator ^ 2)
    (population_gap : ∀ index delta, delta ≠ 0 →
      gap ≤ RC4Correlation.populationScore
        (RC4UniformJoint.distribution index) 0 -
          RC4Correlation.populationScore
            (RC4UniformJoint.distribution index) delta)
    (large_gap : 8 * ((numerator : ℝ) / denominator) < gap)
    (run_independent : ∀ run,
      iIndepFun (RC4SampledRecovery.runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i < n,
      Measurable (RC4SampledRecovery.runKey runs run i))
    (run_uniform : ∀ run, ∀ i < n, ∀ key : Key,
      μ.real {outcome |
        RC4SampledRecovery.runKey runs run i outcome = key} =
          1 / (Fintype.card Key : ℝ)) :
    μ.real {outcome |
      ¬ hostCertified (runs outcome) cookie numerator denominator ∨
        RC4UniformJoint.wrongCookie (runs outcome) cookie} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  have bad_bound := RC4SampledRecovery.uniform_17_run_bad_bin_rational_128
    μ runs numerator denominator n_positive denominator_positive radius_guard
    run_independent run_measurable run_uniform
  have radius_nonnegative : 0 ≤ (numerator : ℝ) / denominator :=
    div_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)
  exact (measureReal_mono (by
    intro outcome failure
    rcases failure with uncertified | wrong
    · by_contra good
      exact uncertified (no_bad_bin_implies_host_certified runs cookie outcome
        numerator denominator gap n_positive denominator_positive
        population_gap large_gap good)
    · have wrong_joint : RC4CorrelationJoint.wrongOutput
          (fun outcome position => cookieCounts (runs outcome) position)
          (fun outcome index => calibrationCounts (runs outcome) index)
          alignment cookie outcome :=
        (RC4UniformJoint.wrong_cookie_eq_joint_wrong runs cookie outcome).mp wrong
      exact RC4CorrelationJoint.wrong_output_implies_bad_bin
        (fun outcome position => cookieCounts (runs outcome) position)
        (fun outcome index => calibrationCounts (runs outcome) index)
        RC4UniformJoint.distribution alignment cookie n
        ((numerator : ℝ) / denominator) gap n_positive
        (by intro outcome index; exact calibration_counts_sum (runs outcome) index)
        RC4UniformJoint.distribution_nonnegative
        RC4UniformJoint.distribution_normalized population_gap
        (by linarith) outcome wrong_joint)
    (by finiteness)).trans bad_bound

/-- Exact finite-query conditional contract: with an actual RC4 score gap
    at least `a/d`, `floor(18176 d²/a²)+1` samples in each of 17 runs make
    wrong output or no certificate jointly at most `2^-128`. -/
theorem host_total_failure_rational_gap_budget_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (numerator denominator : Nat)
    (numerator_positive : 0 < numerator)
    (denominator_positive : 0 < denominator)
    (runs : Ω → Fin 17 →
      Fin (RC4CorrelationBudget.rationalCertifiedBudget numerator denominator) → Key)
    (cookie : Fin 30 → Byte)
    (population_gap : ∀ index delta, delta ≠ 0 →
      ((numerator : ℝ) / denominator) ≤
        RC4Correlation.populationScore
          (RC4UniformJoint.distribution index) 0 -
          RC4Correlation.populationScore
            (RC4UniformJoint.distribution index) delta)
    (run_independent : ∀ run,
      iIndepFun (RC4SampledRecovery.runKey runs run) μ)
    (run_measurable : ∀ run,
      ∀ i < RC4CorrelationBudget.rationalCertifiedBudget numerator denominator,
        Measurable (RC4SampledRecovery.runKey runs run i))
    (run_uniform : ∀ run,
      ∀ i < RC4CorrelationBudget.rationalCertifiedBudget numerator denominator,
        ∀ key : Key,
          μ.real {outcome |
            RC4SampledRecovery.runKey runs run i outcome = key} =
              1 / (Fintype.card Key : ℝ)) :
    μ.real {outcome |
      ¬ hostCertified (runs outcome) cookie numerator (16 * denominator) ∨
        RC4UniformJoint.wrongCookie (runs outcome) cookie} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  exact host_total_failure_rational_128 μ runs cookie numerator
    (16 * denominator) ((numerator : ℝ) / denominator)
    (by simp [RC4CorrelationBudget.rationalCertifiedBudget])
    (by positivity)
    (RC4CorrelationBudget.rational_certified_budget_guard numerator denominator
      numerator_positive)
    population_gap
    (by simpa only [Nat.cast_mul, Nat.cast_ofNat] using
      (RC4CorrelationBudget.rational_gap_exceeds_eight_radii numerator denominator
        numerator_positive denominator_positive))
    run_independent run_measurable run_uniform

end Cryptopals.RC4HostCertificate
