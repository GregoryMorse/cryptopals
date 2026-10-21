import RC4ReferenceNearPointwise

/-! The fixed-reference near-winner bound across the 30-byte cookie.
    The numerical allowance is the proven eight-term log-weight error. -/
namespace Cryptopals.RC4ReferenceNearAggregate

open Cryptopals.RC4ReferenceRobustMoment
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256

noncomputable def threshold : ℝ :=
  2 * (1016985400 : ℝ) *
    ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)

theorem uniform_fixed_reference_near_aggregate_129
    (useZ16 : Fin 30 → Bool)
    (close16 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value - q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (close32 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value - q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (delta : Fin 255 → Byte) (nonzero : ∀ rival, delta rival ≠ 0) :
    (∑ position : Fin 30, ∑ rival : Fin 255,
      RC4FixedReferenceTail.referenceNearBadMass
        (selectedLaw useZ16 position)
        (selectedReference useZ16 position)
        (delta rival) 1016985400 threshold) ≤
      (1 / 2 : ℝ) ^ 129 := by
  exact (RC4FixedReferenceTail.aggregate_near_reference_bad_mass_bound
    (selectedLaw useZ16) (selectedReference useZ16) delta
    1016985400 threshold
    (Real.exp threshold *
      (1 - (z32ModeLoss - z32Error)) ^ (1016985400 : Nat))
    (fun position rival =>
      RC4ReferenceNearPointwise.selected_near_tail_bound
        useZ16 close16 close32 position (delta rival) (nonzero rival)
        1016985400 threshold)).trans
    (by simpa only [threshold, mul_assoc] using fixed_reference_near_budget_129)

end Cryptopals.RC4ReferenceNearAggregate
