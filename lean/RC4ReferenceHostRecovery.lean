import RC4ReferenceAlignment
import RC4ReferenceHostSelector
import RC4ReferenceHostDecisionJoint

/-! The modeled sixteen-run fixed-reference RC4 attack: aligned
    ciphertext histograms, exact integer first-maximum scan, and its
    observed margin certificate. -/
namespace Cryptopals.RC4ReferenceHostRecovery

open Cryptopals.RC4AffinityJoint
open Cryptopals.RC4ReferenceRobustMoment
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

def useZ16 (position : Fin 30) : Bool := decide (position.val < 16)

theorem stream_position_matches (position : Fin 30) :
    RC4SampleHist.streamIndex position =
      if useZ16 position then 15 else 31 := by
  by_cases early : position.val < 16 <;>
    simp [useZ16, RC4SampleHist.streamIndex, early]

def selected {n : Nat} (runs : Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) : Byte :=
  RC4ReferenceHostSelector.winner
    (RC4ReferenceAlignment.ciphertextCounts runs cookie position)
    (RC4ReferenceNearHostJoint.selectedCount useZ16 position)

theorem selected_maximal {n : Nat}
    (runs : Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) (candidate : Byte) :
    RC4ReferenceIntegerModel.hostScore
        (RC4Likelihood.shifted
          (RC4SampleHist.histogram
            (RC4ReferenceAlignment.sampleBytes runs position))
          (cookie position))
        (RC4ReferenceNearHostJoint.selectedCount useZ16 position)
        candidate ≤
      RC4ReferenceIntegerModel.hostScore
        (RC4Likelihood.shifted
          (RC4SampleHist.histogram
            (RC4ReferenceAlignment.sampleBytes runs position))
          (cookie position))
        (RC4ReferenceNearHostJoint.selectedCount useZ16 position)
        (selected runs cookie position) := by
  have h := RC4ReferenceHostSelector.winner_max
    (RC4ReferenceAlignment.ciphertextCounts runs cookie position)
    (RC4ReferenceNearHostJoint.selectedCount useZ16 position) candidate
  simpa only [RC4ReferenceHostSelector.score, selected,
    RC4ReferenceAlignment.ciphertext_counts_eq_shifted,
    RC4ReferenceAlignment.keystreamCounts] using h

theorem uniform_wrong_or_no_certificate_mass_129
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (runs : Ω → Fin 16 → Fin 1016985400 → Key)
    (cookie : Fin 30 → Byte)
    (close16 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value - q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (close32 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value - q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome =>
        RC4ReferenceAlignment.sampleBytes (runs outcome) position = samples) =
        RC4Affinity.sampleWeight (selectedLaw useZ16 position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      selected (runs outcome) cookie position ≠ cookie position ∨
        ¬RC4ReferenceHostDecision.certificate
          (RC4Likelihood.shifted
            (RC4SampleHist.histogram
              (RC4ReferenceAlignment.sampleBytes (runs outcome) position))
            (cookie position))
          (RC4ReferenceNearHostJoint.selectedCount useZ16 position)
          1016985400 (selected (runs outcome) cookie position)) ≤
      (1 / 2 : ℝ) ^ 129 := by
  exact RC4ReferenceHostDecisionJoint.uniform_wrong_or_no_certificate_mass_129
    mass nonnegative
    (fun outcome position =>
      RC4ReferenceAlignment.sampleBytes (runs outcome) position)
    useZ16 cookie
    (fun outcome position => selected (runs outcome) cookie position)
    (fun outcome position candidate =>
      selected_maximal (runs outcome) cookie position candidate)
    close16 close32 marginal

end Cryptopals.RC4ReferenceHostRecovery
