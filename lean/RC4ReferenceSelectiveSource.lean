import RC4ReferenceSelectiveCalibration
import RC4UniformKeyMeasure

/-! Selective soundness of a fresh RC4 reference table under independent,
    uniformly sampled 128-bit keys. This does not bound table rejection. -/
namespace Cryptopals.RC4ReferenceSelectiveSource

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4ReferenceCounts

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

theorem uniform_key_selective_false_acceptance_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keys : Fin 2 → Fin sampleCount → Ω → Key)
    (independent : ∀ position, iIndepFun (keys position) μ)
    (measurable : ∀ position index,
      Measurable (keys position index))
    (uniform : ∀ position index key,
      μ.real {outcome | keys position index outcome = key} =
        1 / (Fintype.card Key : ℝ)) :
    μ.real {outcome | ∃ position : Fin 2, ∃ value : Byte,
      (RC4BernoulliCalibration.binCount
        (fun index => RC4Core.keyByte (keys position index outcome)
          (RC4ReferenceCalibration.outputPosition position)) value : ℝ) ≤
          143000000000 ∧
      (8000000 : ℝ) ≤
        |(RC4BernoulliCalibration.binCount
          (fun index => RC4Core.keyByte (keys position index outcome)
            (RC4ReferenceCalibration.outputPosition position)) value : ℝ) -
          sampleCount *
            RC4ReferenceCalibration.uniformKeyPopulation position value|} ≤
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
  have measurable_bytes (position : Fin 2) (index : Fin sampleCount) :
      Measurable (draw position index) := by
    have fmeas : Measurable (fun key : Key => RC4Core.keyByte key
        (RC4ReferenceCalibration.outputPosition position)) :=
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
  have p_at_most_one (position : Fin 2) (value : Byte) :
      RC4ReferenceCalibration.uniformKeyPopulation position value ≤ 1 := by
    rw [← law position value ⟨0, by decide⟩]
    exact measureReal_le_one
  exact RC4ReferenceSelectiveCalibration.all_bins_selective_false_acceptance
    μ draw RC4ReferenceCalibration.uniformKeyPopulation
    p_at_most_one independent_bytes measurable_bytes law

/-- Passing the observable upper-bin guard while hiding a population error
    is a subset of the selective bad event. No historical table is used. -/
theorem uniform_key_guarded_calibration_error_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keys : Fin 2 → Fin sampleCount → Ω → Key)
    (independent : ∀ position, iIndepFun (keys position) μ)
    (measurable : ∀ position index,
      Measurable (keys position index))
    (uniform : ∀ position index key,
      μ.real {outcome | keys position index outcome = key} =
        1 / (Fintype.card Key : ℝ)) :
    μ.real {outcome |
      (∀ position : Fin 2, ∀ value : Byte,
        (RC4BernoulliCalibration.binCount
          (fun index => RC4Core.keyByte (keys position index outcome)
            (RC4ReferenceCalibration.outputPosition position)) value : ℝ) ≤
              143000000000) ∧
      (∃ position : Fin 2, ∃ value : Byte,
        (8000000 : ℝ) ≤
          |(RC4BernoulliCalibration.binCount
            (fun index => RC4Core.keyByte (keys position index outcome)
              (RC4ReferenceCalibration.outputPosition position)) value : ℝ) -
            sampleCount *
              RC4ReferenceCalibration.uniformKeyPopulation position value|)} ≤
      (1 / 2 : ℝ) ^ 130 := by
  have subset :
      {outcome |
        (∀ position : Fin 2, ∀ value : Byte,
          (RC4BernoulliCalibration.binCount
            (fun index => RC4Core.keyByte (keys position index outcome)
              (RC4ReferenceCalibration.outputPosition position)) value : ℝ) ≤
                143000000000) ∧
        (∃ position : Fin 2, ∃ value : Byte,
          (8000000 : ℝ) ≤
            |(RC4BernoulliCalibration.binCount
              (fun index => RC4Core.keyByte (keys position index outcome)
                (RC4ReferenceCalibration.outputPosition position)) value : ℝ) -
              sampleCount *
                RC4ReferenceCalibration.uniformKeyPopulation position value|)} ⊆
      {outcome | ∃ position : Fin 2, ∃ value : Byte,
        (RC4BernoulliCalibration.binCount
          (fun index => RC4Core.keyByte (keys position index outcome)
            (RC4ReferenceCalibration.outputPosition position)) value : ℝ) ≤
              143000000000 ∧
        (8000000 : ℝ) ≤
          |(RC4BernoulliCalibration.binCount
            (fun index => RC4Core.keyByte (keys position index outcome)
              (RC4ReferenceCalibration.outputPosition position)) value : ℝ) -
            sampleCount *
              RC4ReferenceCalibration.uniformKeyPopulation position value|} := by
    intro outcome h
    obtain ⟨position, value, error⟩ := h.2
    exact ⟨position, value, h.1 position value, error⟩
  exact (measureReal_mono subset).trans
    (uniform_key_selective_false_acceptance_130 μ keys
      independent measurable uniform)

end Cryptopals.RC4ReferenceSelectiveSource
