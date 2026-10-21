import RC4BernoulliCalibration
import RC4ReferenceFreshCertificate
import RC4UniformKeyMeasure

/-! The fresh-reference concentration event instantiated with independent
    uniform 128-bit RC4 keys, for output positions z16 and z32. -/
namespace Cryptopals.RC4ReferenceFreshSource

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4ReferenceCounts

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

theorem uniform_key_fresh_reference_accuracy_measure_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keys : Fin 2 → Fin sampleCount → Ω → Key)
    (independent : ∀ position, iIndepFun (keys position) μ)
    (measurable : ∀ position index,
      Measurable (keys position index))
    (uniform : ∀ position index key,
      μ.real {outcome | keys position index outcome = key} =
        1 / (Fintype.card Key : ℝ))
    (published_accuracy : ∀ position value,
      |RC4ReferenceCalibration.uniformKeyPopulation position value -
        RC4ReferenceFreshCertificate.publishedTable
          (position = 0) value| ≤
        (radiusCount : ℝ) / sampleCount) :
    μ.real {outcome | ∃ position : Fin 2, ∃ value : Byte,
      (8000000 : ℝ) ≤
        |(RC4BernoulliCalibration.binCount
            (fun index => RC4Core.keyByte
              (keys position index outcome)
              (RC4ReferenceCalibration.outputPosition position))
            value : ℝ) -
          sampleCount *
            RC4ReferenceCalibration.uniformKeyPopulation position value|} ≤
      (1 / 2 : ℝ) ^ 130 := by
  let draw : Fin 2 → Fin sampleCount → Ω → Byte :=
    fun position index outcome =>
      RC4Core.keyByte (keys position index outcome)
        (RC4ReferenceCalibration.outputPosition position)
  have cap (position : Fin 2) (value : Byte) :
      RC4ReferenceCalibration.uniformKeyPopulation position value ≤
        RC4BernoulliTailBudget.populationCap := by
    have bound := RC4ReferenceFreshGuard.population_cap_of_published_accuracy
      (RC4ReferenceFreshCertificate.publishedCount (position = 0) value)
      (RC4ReferenceCalibration.uniformKeyPopulation position value)
      (RC4ReferenceFreshGuard.published_count_bounds
        (position = 0) value).2
      (published_accuracy position value)
    simpa only [RC4ReferenceFreshCertificate.publishedTable,
      RC4BernoulliTailBudget.populationCap] using bound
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
  exact RC4BernoulliCalibration.fresh_reference_accuracy_measure_130
    μ draw RC4ReferenceCalibration.uniformKeyPopulation
    cap independent_bytes measurable_bytes law

end Cryptopals.RC4ReferenceFreshSource
