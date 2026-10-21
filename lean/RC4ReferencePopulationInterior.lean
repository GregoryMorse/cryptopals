import RC4ReferenceObservableGuard
import RC4ReferenceFreshGuard

/-! Exact population conditions sufficient for a fresh RC4 reference row
    to pass the observable guard whenever every bin is within 8 million
    counts of its expectation. Proving these conditions for the actual
    128-bit-key RC4 law remains a separate research obligation. -/
namespace Cryptopals.RC4ReferencePopulationInterior

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4ReferenceCounts

abbrev Byte := Fin 256

private theorem normalized_difference (count population denominator : ℝ)
    (nonzero : denominator ≠ 0) :
    count / denominator - population =
      (count - denominator * population) / denominator := by
  field_simp

structure Interior (p : Fin 2 → Byte → ℝ)
    (mode : Fin 2 → Byte) : Prop where
  lower : ∀ position value,
    (137217261181 : ℝ) / sampleCount ≤ p position value
  upper : ∀ position value,
    p position value ≤ (142383746746 : ℝ) / sampleCount
  modeGap : ∀ position value, value ≠ mode position →
    (2608348203 : ℝ) / sampleCount ≤
      p position (mode position) - p position value
  xorDistance : ∀ position shift,
    (∑ value : Byte,
      |p position (value ^^^ shift) - p position value|) ≤
      (78331965852 : ℝ) / sampleCount

theorem historical_accuracy_implies_interior
    (p : Fin 2 → Byte → ℝ)
    (close : ∀ position value,
      |p position value -
        RC4ReferenceFreshCertificate.publishedTable
          (position = 0) value| ≤
        (radiusCount : ℝ) / sampleCount) :
    Interior p (fun position =>
      RC4ReferenceFreshCertificate.publishedMode (position = 0)) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro position value
    have bounds := RC4ReferenceFreshGuard.published_count_bounds
      (position = 0) value
    have published_lower : (137266888856 : ℝ) ≤
        RC4ReferenceFreshCertificate.publishedCount
          (position = 0) value := by
      exact_mod_cast bounds.1
    have error := (abs_le.mp (close position value)).1
    have positive : (0 : ℝ) < sampleCount := by norm_num [sampleCount]
    have published_lower_normalized :
        (137266888856 : ℝ) / sampleCount ≤
          RC4ReferenceFreshCertificate.publishedTable
            (position = 0) value := by
      exact div_le_div_of_nonneg_right published_lower positive.le
    have identity : (137266888856 : ℝ) / sampleCount -
        radiusCount / sampleCount = 137217261181 / sampleCount := by
      simp only [radiusCount]
      ring
    linarith
  · intro position value
    have bounds := RC4ReferenceFreshGuard.published_count_bounds
      (position = 0) value
    have published_upper :
        (RC4ReferenceFreshCertificate.publishedCount
          (position = 0) value : ℝ) ≤ 142334119071 := by
      exact_mod_cast bounds.2
    have error := (abs_le.mp (close position value)).2
    have positive : (0 : ℝ) < sampleCount := by norm_num [sampleCount]
    have published_upper_normalized :
        RC4ReferenceFreshCertificate.publishedTable
            (position = 0) value ≤
          (142334119071 : ℝ) / sampleCount := by
      exact div_le_div_of_nonneg_right published_upper positive.le
    have identity : (142334119071 : ℝ) / sampleCount +
        radiusCount / sampleCount = 142383746746 / sampleCount := by
      simp only [radiusCount]
      ring
    linarith
  · intro position value different
    exact RC4ReferenceFreshGuard.mode_gap_stable
      (RC4ReferenceFreshCertificate.publishedTable (position = 0))
      (p position)
      (RC4ReferenceFreshCertificate.publishedMode (position = 0))
      ((radiusCount : ℝ) / sampleCount)
      ((2608348203 : ℝ) / sampleCount)
      (close position)
      (by
        intro other other_ne
        have gap := RC4ReferenceFreshCertificate.published_mode_gap
          (position = 0) other other_ne
        have identity : (2608348203 : ℝ) / sampleCount +
            2 * (radiusCount / sampleCount) =
              2707603553 / sampleCount := by
          simp only [radiusCount]
          ring
        linarith)
      value different
  · intro position shift
    exact RC4ReferenceFreshGuard.xor_distance_stable
      (RC4ReferenceFreshCertificate.publishedTable (position = 0))
      (p position) shift ((radiusCount : ℝ) / sampleCount)
      ((78331965852 : ℝ) / sampleCount)
      (close position)
      (by
        have distance := RC4ReferenceFreshCertificate.published_xor_distance
          (position = 0) shift
        have identity : (52922596252 : ℝ) / sampleCount +
            512 * (radiusCount / sampleCount) =
              78331965852 / sampleCount := by
          simp only [radiusCount]
          ring
        linarith)

theorem interior_population_cap
    (p : Fin 2 → Byte → ℝ) (mode : Fin 2 → Byte)
    (interior : Interior p mode) (position : Fin 2) (value : Byte) :
    p position value ≤ RC4BernoulliTailBudget.populationCap := by
  have h := interior.upper position value
  dsimp [RC4BernoulliTailBudget.populationCap]
  exact h.trans (by norm_num [sampleCount])

theorem close_implies_observed
    {Reference : Type*}
    (keys : Fin 2 → Fin sampleCount → Reference → RC4Core.Key)
    (reference : Reference) (mode : Fin 2 → Byte)
    (interior : Interior
      RC4ReferenceCalibration.uniformKeyPopulation mode)
    (close : ∀ position value,
      |RC4ReferenceSelectiveJoint.table keys reference position value -
        RC4ReferenceCalibration.uniformKeyPopulation position value| ≤
          (8000000 : ℝ) / sampleCount) :
    RC4ReferenceSelectiveJoint.ObservedGuard keys reference mode := by
  have positive : (0 : ℝ) < sampleCount := by norm_num [sampleCount]
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro position value
    have h := (abs_le.mp (close position value)).1
    have p := interior.lower position value
    dsimp [RC4ReferenceSelectiveJoint.table] at h
    have q : (137209261181 : ℝ) / sampleCount ≤
        (RC4ReferenceSelectiveJoint.rowCount keys reference
          position value : ℝ) / sampleCount := by
      have identity : (137217261181 : ℝ) / sampleCount -
          8000000 / sampleCount = 137209261181 / sampleCount := by ring
      linarith [identity]
    exact (div_le_div_iff_of_pos_right positive).mp q
  · intro position value
    have h := (abs_le.mp (close position value)).2
    have p := interior.upper position value
    dsimp [RC4ReferenceSelectiveJoint.table] at h
    have q : (RC4ReferenceSelectiveJoint.rowCount keys reference
          position value : ℝ) / sampleCount ≤
        (142391746746 : ℝ) / sampleCount := by
      have identity : (142383746746 : ℝ) / sampleCount +
          8000000 / sampleCount = 142391746746 / sampleCount := by ring
      linarith [identity]
    exact (div_le_div_iff_of_pos_right positive).mp q
  · intro position value different
    exact RC4ReferenceFreshGuard.mode_gap_stable
      (RC4ReferenceCalibration.uniformKeyPopulation position)
      (RC4ReferenceSelectiveJoint.table keys reference position)
      (mode position) ((8000000 : ℝ) / sampleCount)
      ((2592348203 : ℝ) / sampleCount)
      (close position)
      (by
        intro other other_ne
        have h := interior.modeGap position other other_ne
        have identity : (2592348203 : ℝ) / sampleCount +
            2 * (8000000 / sampleCount) =
              2608348203 / sampleCount := by ring
        linarith [identity])
      value different
  · intro position shift
    exact RC4ReferenceFreshGuard.xor_distance_stable
      (RC4ReferenceCalibration.uniformKeyPopulation position)
      (RC4ReferenceSelectiveJoint.table keys reference position)
      shift ((8000000 : ℝ) / sampleCount)
      ((82427965852 : ℝ) / sampleCount)
      (close position)
      (by
        have h := interior.xorDistance position shift
        have identity : (78331965852 : ℝ) / sampleCount +
            512 * (8000000 / sampleCount) =
              82427965852 / sampleCount := by ring
        linarith [identity])

/-- Under an exact interior condition on the true uniform-key byte law,
    a fresh 2^45-sample pair rejects the observable guard with probability
    at most 2^-130. This does not assert the interior condition for RC4. -/
theorem uniform_key_guard_rejection_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keys : Fin 2 → Fin sampleCount → Ω → RC4Core.Key)
    (mode : Fin 2 → Byte)
    (independent : ∀ position, iIndepFun (keys position) μ)
    (measurable : ∀ position index,
      Measurable (keys position index))
    (uniform : ∀ position index key,
      μ.real {outcome | keys position index outcome = key} =
        1 / (Fintype.card RC4Core.Key : ℝ))
    (interior : Interior
      RC4ReferenceCalibration.uniformKeyPopulation mode) :
    μ.real {reference |
      ¬ RC4ReferenceSelectiveJoint.ObservedGuard keys reference mode} ≤
      (1 / 2 : ℝ) ^ 130 := by
  let draw : Fin 2 → Fin sampleCount → Ω → Byte :=
    fun position index outcome =>
      RC4Core.keyByte (keys position index outcome)
        (RC4ReferenceCalibration.outputPosition position)
  have independent_bytes (position : Fin 2) :
      iIndepFun (draw position) μ := by
    have h := (independent position).comp
      (fun _ key => RC4Core.keyByte key
        (RC4ReferenceCalibration.outputPosition position))
      (fun _ => measurable_of_finite _)
    simpa only [draw, Function.comp_def] using h
  have measurable_bytes (position : Fin 2)
      (index : Fin sampleCount) :
      Measurable (draw position index) := by
    have fmeas : Measurable (fun key : RC4Core.Key => RC4Core.keyByte
        key (RC4ReferenceCalibration.outputPosition position)) :=
      measurable_of_finite _
    exact fmeas.comp (measurable position index)
  have law (position : Fin 2) (value : Byte)
      (index : Fin sampleCount) :
      μ.real {outcome | draw position index outcome = value} =
        RC4ReferenceCalibration.uniformKeyPopulation position value := by
    have h := RC4UniformKeyMeasure.key_byte_law_of_uniform_key
      μ (keys position index) (measurable position index)
      (uniform position index)
      (RC4ReferenceCalibration.outputPosition position) value
    simpa only [draw,
      RC4ReferenceCalibration.uniformKeyPopulation] using h
  have tail := RC4BernoulliCalibration.fresh_reference_accuracy_measure_130
    μ draw RC4ReferenceCalibration.uniformKeyPopulation
    (interior_population_cap _ mode interior)
    independent_bytes measurable_bytes law
  have subset :
      {reference |
        ¬ RC4ReferenceSelectiveJoint.ObservedGuard keys reference mode} ⊆
      {reference | ∃ position : Fin 2, ∃ value : Byte,
        (8000000 : ℝ) ≤
          |(RC4BernoulliCalibration.binCount
            (fun index => draw position index reference) value : ℝ) -
            sampleCount *
              RC4ReferenceCalibration.uniformKeyPopulation position value|} := by
    intro reference rejected
    by_contra no_error
    have close (position : Fin 2) (value : Byte) :
        |RC4ReferenceSelectiveJoint.table keys reference position value -
          RC4ReferenceCalibration.uniformKeyPopulation position value| ≤
            (8000000 : ℝ) / sampleCount := by
      have small :
          |(RC4ReferenceSelectiveJoint.rowCount keys reference
              position value : ℝ) -
            sampleCount *
              RC4ReferenceCalibration.uniformKeyPopulation position value| <
                8000000 := by
        apply lt_of_not_ge
        intro large
        apply no_error
        exact ⟨position, value, large⟩
      have hn : (0 : ℝ) < sampleCount := by norm_num [sampleCount]
      have identity :
          RC4ReferenceSelectiveJoint.table keys reference position value -
            RC4ReferenceCalibration.uniformKeyPopulation position value =
          ((RC4ReferenceSelectiveJoint.rowCount keys reference
              position value : ℝ) -
            sampleCount *
              RC4ReferenceCalibration.uniformKeyPopulation position value) /
              sampleCount := by
        exact normalized_difference _ _ _ hn.ne'
      rw [identity, abs_div, abs_of_pos hn]
      exact (div_lt_div_of_pos_right small hn).le
    exact rejected (close_implies_observed keys reference mode interior close)
  exact (measureReal_mono subset).trans tail

theorem uniform_key_host_bool_rejection_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keys : Fin 2 → Fin sampleCount → Ω → RC4Core.Key)
    (mode : Fin 2 → Byte)
    (independent : ∀ position, iIndepFun (keys position) μ)
    (measurable : ∀ position index,
      Measurable (keys position index))
    (uniform : ∀ position index key,
      μ.real {outcome | keys position index outcome = key} =
        1 / (Fintype.card RC4Core.Key : ℝ))
    (interior : Interior
      RC4ReferenceCalibration.uniformKeyPopulation mode) :
    μ.real {reference |
      RC4ReferenceObservableGuard.hostGuardBool
        (RC4ReferenceSelectiveJoint.rowCount keys reference) ≠ true} ≤
      (1 / 2 : ℝ) ^ 130 := by
  have subset :
      {reference |
        RC4ReferenceObservableGuard.hostGuardBool
          (RC4ReferenceSelectiveJoint.rowCount keys reference) ≠ true} ⊆
      {reference |
        ¬ RC4ReferenceSelectiveJoint.ObservedGuard keys reference mode} := by
    intro reference rejected accepted
    exact rejected
      (RC4ReferenceObservableGuard.fixed_mode_guard_implies_host_bool
        keys reference mode accepted)
  exact (measureReal_mono subset).trans
    (uniform_key_guard_rejection_130 μ keys mode independent
      measurable uniform interior)

end Cryptopals.RC4ReferencePopulationInterior
