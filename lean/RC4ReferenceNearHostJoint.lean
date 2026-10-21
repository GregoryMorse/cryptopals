import RC4ReferenceNearConcrete
import RC4ReferenceHostMarginBridge

/-! Conditional 30-byte bound for the exact integer-score margin used
    by both host implementations, modeled on keystream histograms. -/
namespace Cryptopals.RC4ReferenceNearHostJoint

open Cryptopals.RC4AffinityJoint
open Cryptopals.RC4ReferenceRobustMoment
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256

def selectedCount (useZ16 : Fin 30 → Bool)
    (position : Fin 30) : Byte → Nat :=
  if useZ16 position then
    RC4ReferenceCounts.z16Count
  else RC4ReferenceCounts.z32Count

private theorem selected_approximate_eq_normalized
    (useZ16 : Fin 30 → Bool) (position : Fin 30) :
    RC4ReferenceNearConcrete.selectedApproximate useZ16 position =
      RC4ReferenceHostMarginBridge.normalizedApproximate
        (selectedCount useZ16 position) := by
  funext value
  cases h : useZ16 position with
  | false =>
      simp only [RC4ReferenceNearConcrete.selectedApproximate,
        selectedCount, h, Bool.false_eq_true, ↓reduceIte,
        RC4ReferenceNormalizedWeight.approximate32,
        RC4ReferenceHostMarginBridge.normalizedApproximate]
  | true =>
      simp only [RC4ReferenceNearConcrete.selectedApproximate,
        selectedCount, h, ↓reduceIte,
        RC4ReferenceNormalizedWeight.approximate16,
        RC4ReferenceHostMarginBridge.normalizedApproximate]

theorem uniform_missing_host_margin_mass_129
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
        RC4ReferenceIntegerModel.hostScore
            (RC4SampleHist.histogram (sample outcome position))
            (selectedCount useZ16 position) 0 ≤
          RC4ReferenceIntegerModel.hostScore
            (RC4SampleHist.histogram (sample outcome position))
            (selectedCount useZ16 position) delta +
              2 * (1016985400 : Int) * 8193) ≤
      (1 / 2 : ℝ) ^ 129 := by
  have covered (outcome : Ω)
      (missing : ∃ position : Fin 30,
        ∃ delta : Byte, delta ≠ 0 ∧
          RC4ReferenceIntegerModel.hostScore
              (RC4SampleHist.histogram (sample outcome position))
              (selectedCount useZ16 position) 0 ≤
            RC4ReferenceIntegerModel.hostScore
              (RC4SampleHist.histogram (sample outcome position))
              (selectedCount useZ16 position) delta +
                2 * (1016985400 : Int) * 8193) :
      ∃ position : Fin 30, ∃ delta : Byte, delta ≠ 0 ∧
        RC4Likelihood.score
            (RC4SampleHist.histogram (sample outcome position))
            (RC4ReferenceNearConcrete.selectedApproximate useZ16 position) 0 ≤
          RC4Likelihood.score
            (RC4SampleHist.histogram (sample outcome position))
            (RC4ReferenceNearConcrete.selectedApproximate useZ16 position) delta +
              2 * (1016985400 : ℝ) *
                RC4ReferenceNearMarginJoint.epsilon := by
    obtain ⟨position, delta, nonzero, small⟩ := missing
    have h := RC4ReferenceHostMarginBridge.small_host_margin_implies_normalized_margin
      (RC4SampleHist.histogram (sample outcome position))
      (selectedCount useZ16 position) 1016985400 delta
      (RC4SampleHist.histogram_sum (sample outcome position)) small
    refine ⟨position, delta, nonzero, ?_⟩
    simpa [← selected_approximate_eq_normalized useZ16 position,
      RC4ReferenceNearMarginJoint.epsilon] using h
  exact (event_mass_mono mass nonnegative _ _ covered).trans
    (RC4ReferenceNearConcrete.uniform_missing_reference_margin_mass_129
      mass nonnegative sample useZ16 close16 close32 marginal)

end Cryptopals.RC4ReferenceNearHostJoint
