import RC4ArrayRefinement
import RC4UniformKeyMeasure

/-! The array-shaped KSA/PRGA implementation has exactly the same output
    law as the permutation model when its 128-bit key draw is uniform. -/
namespace Cryptopals.RC4ArrayUniformLaw

open MeasureTheory

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

noncomputable def byteProbability (position : Nat) (value : Byte) : ℝ :=
  (((Finset.univ : Finset Key).filter fun key =>
    RC4ArrayRefinement.keyByte key position = value).card : ℝ) /
      Fintype.card Key

theorem byte_probability_eq_core (position : Nat) (value : Byte) :
    byteProbability position value =
      RC4UniformBias.byteProbability position value := by
  simp only [byteProbability, RC4ArrayRefinement.key_byte_eq_core]
  rfl

theorem key_byte_law_of_uniform_key
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (draw : Ω → Key) (draw_measurable : Measurable draw)
    (uniform : ∀ key : Key,
      μ.real {outcome | draw outcome = key} = 1 / (Fintype.card Key : ℝ))
    (position : Nat) (value : Byte) :
    μ.real {outcome |
      RC4ArrayRefinement.keyByte (draw outcome) position = value} =
        byteProbability position value := by
  simpa only [RC4ArrayRefinement.key_byte_eq_core,
    byte_probability_eq_core] using
    RC4UniformKeyMeasure.key_byte_law_of_uniform_key
      μ draw draw_measurable uniform position value

end Cryptopals.RC4ArrayUniformLaw
