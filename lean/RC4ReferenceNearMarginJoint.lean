import RC4ReferenceNearJoint
import RC4ReferenceNearMarginBridge

/-! Conditional 30-byte probability bound for a missing true-byte margin.
    No independence between positions is assumed. -/
namespace Cryptopals.RC4ReferenceNearMarginJoint

open Cryptopals.RC4AffinityJoint
open Cryptopals.RC4ReferenceRobustMoment
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256

noncomputable def epsilon : ℝ :=
  (1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96

theorem missing_true_margin_mass_129
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin 1016985400 → Byte)
    (useZ16 : Fin 30 → Bool)
    (approximate : Fin 30 → Byte → ℝ)
    (positive : ∀ position value,
      0 < selectedReference useZ16 position value)
    (weight_error : ∀ position value,
      |Real.log (selectedReference useZ16 position value) -
        approximate position value| ≤ epsilon)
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
            (approximate position) 0 ≤
          RC4Likelihood.score
            (RC4SampleHist.histogram (sample outcome position))
            (approximate position) delta +
              2 * (1016985400 : ℝ) * epsilon) ≤
      (1 / 2 : ℝ) ^ 129 := by
  have covered (outcome : Ω)
      (missing : ∃ position : Fin 30,
        ∃ delta : Byte, delta ≠ 0 ∧
          RC4Likelihood.score
              (RC4SampleHist.histogram (sample outcome position))
              (approximate position) 0 ≤
            RC4Likelihood.score
              (RC4SampleHist.histogram (sample outcome position))
              (approximate position) delta +
                2 * (1016985400 : ℝ) * epsilon) :
      ∃ position : Fin 30, ∃ rival : Fin 255,
        Real.exp (-RC4ReferenceNearAggregate.threshold) ≤
          RC4FixedReferenceTail.referenceRatio
            (selectedReference useZ16 position) (Fin.succ rival)
            (sample outcome position) := by
    obtain ⟨position, delta, nonzero, small⟩ := missing
    obtain ⟨rival, near⟩ :=
      RC4ReferenceNearMarginBridge.missing_true_margin_implies_near_event
        (selectedReference useZ16 position) (approximate position)
        epsilon (sample outcome position)
        (positive position) (weight_error position)
        ⟨delta, nonzero, small⟩
    exact ⟨position, rival, by simpa [RC4ReferenceNearAggregate.threshold,
      epsilon] using near⟩
  exact (event_mass_mono mass nonnegative _ _ covered).trans
    (RC4ReferenceNearJoint.uniform_near_reference_event_mass_129
      mass nonnegative sample useZ16 close16 close32 marginal)

end Cryptopals.RC4ReferenceNearMarginJoint
