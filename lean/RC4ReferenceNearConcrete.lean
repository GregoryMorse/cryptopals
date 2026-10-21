import RC4ReferenceNearMarginJoint
import RC4ReferenceNormalizedWeight

/-! Instantiate the conditional missing-margin bound for the pinned
    z16/z32 table's floor-scaled integer-log weights. -/
namespace Cryptopals.RC4ReferenceNearConcrete

open Cryptopals.RC4AffinityJoint
open Cryptopals.RC4ReferenceRobustMoment
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256

noncomputable def selectedApproximate (useZ16 : Fin 30 → Bool)
    (position : Fin 30) : Byte → ℝ :=
  if useZ16 position then
    RC4ReferenceNormalizedWeight.approximate16
  else RC4ReferenceNormalizedWeight.approximate32

private theorem selected_positive (useZ16 : Fin 30 → Bool)
    (position : Fin 30) (value : Byte) :
    0 < selectedReference useZ16 position value := by
  cases h : useZ16 position with
  | false =>
      simp only [selectedReference, h, Bool.false_eq_true, ↓reduceIte]
      exact lt_of_lt_of_le
        (by norm_num [RC4ReferenceCounts.sampleCount] :
          0 < (137301272674 : ℝ) / RC4ReferenceCounts.sampleCount)
        (q32_min value)
  | true =>
      simp only [selectedReference, h, ↓reduceIte]
      exact lt_of_lt_of_le
        (by norm_num [RC4ReferenceCounts.sampleCount] :
          0 < (137266888856 : ℝ) / RC4ReferenceCounts.sampleCount)
        (q16_min value)

private theorem selected_weight_error (useZ16 : Fin 30 → Bool)
    (position : Fin 30) (value : Byte) :
    |Real.log (selectedReference useZ16 position value) -
      selectedApproximate useZ16 position value| ≤
        RC4ReferenceNearMarginJoint.epsilon := by
  cases h : useZ16 position with
  | false =>
      simpa only [selectedReference, selectedApproximate, h,
        Bool.false_eq_true, ↓reduceIte,
        RC4ReferenceNearMarginJoint.epsilon] using
        (RC4ReferenceNormalizedWeight.z32_normalized_weight_error value)
  | true =>
      simpa only [selectedReference, selectedApproximate, h,
        ↓reduceIte, RC4ReferenceNearMarginJoint.epsilon] using
        (RC4ReferenceNormalizedWeight.z16_normalized_weight_error value)

theorem uniform_missing_reference_margin_mass_129
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin 1016985400 → Byte)
    (useZ16 : Fin 30 → Bool)
    (close16 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value - q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (close32 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value - q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (selectedLaw useZ16 position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      ∃ delta : Byte, delta ≠ 0 ∧
        RC4Likelihood.score
            (RC4SampleHist.histogram (sample outcome position))
            (selectedApproximate useZ16 position) 0 ≤
          RC4Likelihood.score
            (RC4SampleHist.histogram (sample outcome position))
            (selectedApproximate useZ16 position) delta +
              2 * (1016985400 : ℝ) *
                RC4ReferenceNearMarginJoint.epsilon) ≤
      (1 / 2 : ℝ) ^ 129 := by
  exact RC4ReferenceNearMarginJoint.missing_true_margin_mass_129
    mass nonnegative sample useZ16
    (selectedApproximate useZ16)
    (selected_positive useZ16)
    (selected_weight_error useZ16)
    close16 close32 marginal

end Cryptopals.RC4ReferenceNearConcrete
