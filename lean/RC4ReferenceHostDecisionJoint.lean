import RC4ReferenceHostDecision
import RC4ReferenceNearHostJoint

/-! Conditional 30-byte bound for a wrong integer-score winner or a
    missing observed margin certificate. -/
namespace Cryptopals.RC4ReferenceHostDecisionJoint

open Cryptopals.RC4AffinityJoint
open Cryptopals.RC4ReferenceRobustMoment
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256

theorem uniform_wrong_or_no_certificate_mass_129
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin 1016985400 → Byte)
    (useZ16 : Fin 30 → Bool) (plaintext : Fin 30 → Byte)
    (selected : Ω → Fin 30 → Byte)
    (maximal : ∀ outcome position candidate,
      RC4ReferenceIntegerModel.hostScore
          (RC4Likelihood.shifted
            (RC4SampleHist.histogram (sample outcome position))
            (plaintext position))
          (RC4ReferenceNearHostJoint.selectedCount useZ16 position)
          candidate ≤
        RC4ReferenceIntegerModel.hostScore
          (RC4Likelihood.shifted
            (RC4SampleHist.histogram (sample outcome position))
            (plaintext position))
          (RC4ReferenceNearHostJoint.selectedCount useZ16 position)
          (selected outcome position))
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
      selected outcome position ≠ plaintext position ∨
        ¬RC4ReferenceHostDecision.certificate
          (RC4Likelihood.shifted
            (RC4SampleHist.histogram (sample outcome position))
            (plaintext position))
          (RC4ReferenceNearHostJoint.selectedCount useZ16 position)
          1016985400 (selected outcome position)) ≤
      (1 / 2 : ℝ) ^ 129 := by
  have covered (outcome : Ω)
      (bad : ∃ position : Fin 30,
        selected outcome position ≠ plaintext position ∨
          ¬RC4ReferenceHostDecision.certificate
            (RC4Likelihood.shifted
              (RC4SampleHist.histogram (sample outcome position))
              (plaintext position))
            (RC4ReferenceNearHostJoint.selectedCount useZ16 position)
            1016985400 (selected outcome position)) :
      ∃ position : Fin 30, ∃ delta : Byte, delta ≠ 0 ∧
        RC4ReferenceIntegerModel.hostScore
            (RC4SampleHist.histogram (sample outcome position))
            (RC4ReferenceNearHostJoint.selectedCount useZ16 position) 0 ≤
          RC4ReferenceIntegerModel.hostScore
            (RC4SampleHist.histogram (sample outcome position))
            (RC4ReferenceNearHostJoint.selectedCount useZ16 position) delta +
              2 * (1016985400 : Int) * 8193 := by
    obtain ⟨position, failure⟩ := bad
    obtain ⟨delta, nonzero, small⟩ :=
      RC4ReferenceHostDecision.wrong_or_no_certificate_covered
        (RC4SampleHist.histogram (sample outcome position))
        (RC4ReferenceNearHostJoint.selectedCount useZ16 position)
        (plaintext position) (selected outcome position) 1016985400
        (maximal outcome position) failure
    exact ⟨position, delta, nonzero, small⟩
  exact (event_mass_mono mass nonnegative _ _ covered).trans
    (RC4ReferenceNearHostJoint.uniform_missing_host_margin_mass_129
      mass nonnegative sample useZ16 close16 close32 marginal)

end Cryptopals.RC4ReferenceHostDecisionJoint
