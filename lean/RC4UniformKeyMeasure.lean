import RC4UniformBias
import RC4BinConcentration

/-! A uniform draw from the exact finite 128-bit key space has the byte law
    defined by RC4UniformBias's key counts. -/
namespace Cryptopals.RC4UniformKeyMeasure

open MeasureTheory

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

theorem key_byte_law_of_uniform_key
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (draw : Ω → Key) (draw_measurable : Measurable draw)
    (uniform : ∀ key : Key,
      μ.real {outcome | draw outcome = key} = 1 / (Fintype.card Key : ℝ))
    (position : Nat) (value : Byte) :
    μ.real {outcome | RC4Core.keyByte (draw outcome) position = value} =
      RC4UniformBias.byteProbability position value := by
  classical
  let matching : Finset Key :=
    (Finset.univ : Finset Key).filter
      (fun key => RC4Core.keyByte key position = value)
  have fibers := MeasureTheory.sum_measureReal_preimage_singleton
    (μ := μ) matching (f := draw) (by
      intro key _
      exact draw_measurable (measurableSet_singleton key))
    (by intro key _; exact measure_ne_top μ _)
  have event_eq : draw ⁻¹' (matching : Set Key) =
      {outcome | RC4Core.keyByte (draw outcome) position = value} := by
    ext outcome
    simp only [Set.mem_preimage, Set.mem_ofPred_eq, Finset.mem_coe,
      matching, Finset.mem_filter, Finset.mem_univ, true_and]
  rw [event_eq] at fibers
  have sum_uniform :
      (∑ key ∈ matching, μ.real (draw ⁻¹' {key})) =
        matching.card / (Fintype.card Key : ℝ) := by
    calc
      _ = ∑ _key ∈ matching, (1 / (Fintype.card Key : ℝ)) := by
        apply Finset.sum_congr rfl
        intro key _
        exact uniform key
      _ = _ := by
        rw [Finset.sum_const]
        simp only [nsmul_eq_mul]
        ring
  rw [sum_uniform] at fibers
  change μ.real {outcome | RC4Core.keyByte (draw outcome) position = value} =
    (matching.card : ℝ) / (Fintype.card Key : ℝ)
  exact fibers.symm

end Cryptopals.RC4UniformKeyMeasure
