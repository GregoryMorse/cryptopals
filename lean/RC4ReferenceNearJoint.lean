import RC4ReferenceNearAggregate
import RC4ReferenceEventPushforward

/-! Near-winner mass in the joint 30-byte experiment. Positions may be
    correlated; only each position's sample law has the product marginal. -/
namespace Cryptopals.RC4ReferenceNearJoint

open Cryptopals.RC4AffinityJoint
open Cryptopals.RC4ReferenceRobustMoment
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256

theorem uniform_near_reference_event_mass_129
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
      ∃ rival : Fin 255,
        Real.exp (-RC4ReferenceNearAggregate.threshold) ≤
          RC4FixedReferenceTail.referenceRatio
            (selectedReference useZ16 position) (Fin.succ rival)
            (sample outcome position)) ≤
      (1 / 2 : ℝ) ^ 129 := by
  exact (RC4ReferenceEventPushforward.whole_near_reference_event_mass_le_aggregate
    mass nonnegative sample
    (selectedLaw useZ16) (selectedReference useZ16)
    Fin.succ RC4ReferenceNearAggregate.threshold marginal).trans
    (RC4ReferenceNearAggregate.uniform_fixed_reference_near_aggregate_129
      useZ16 close16 close32 Fin.succ
      (fun rival => Fin.succ_ne_zero rival))

end Cryptopals.RC4ReferenceNearJoint
