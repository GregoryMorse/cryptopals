import Rsa39FirstAcceptedLabel
import Rsa39GeneralSampler
import ConcreteChallenge60Base

set_option autoImplicit false
set_option maxRecDepth 8192

/-! A capped 125-bit rejection sampler for nonzero challenge-66 subgroup
scalars. It assumes independent uniform raw 125-bit words; it does not assert
that a deterministic SHA-256 stream has that distribution. -/
namespace Cryptopals.Fault66UniformScalarSampler

open MeasureTheory ProbabilityTheory

private abbrev half : Nat := 2 ^ 124
def scalarBound : Nat := Cryptopals.ConcreteCurve.challenge60Order - 1

theorem scalar_bound_range : half ≤ scalarBound ∧ scalarBound ≤ 2 * half := by
  decide

theorem capped_sampler_exhaustion_fraction :
    2 ^ 256 *
      (Cryptopals.Rsa39GeneralSampler.rawUpperRejectedTable
        1 half scalarBound).card ≤
      Fintype.card (Fin 256 → Fin (1 * (2 * half))) := by
  exact Cryptopals.Rsa39GeneralSampler.upper_bound_256_exhaustion_fraction
    1 half scalarBound (by positivity)
    scalar_bound_range.1 scalar_bound_range.2

theorem accepted_scalar_labels_equiprobable
    (first second : Fin (2 * half))
    (firstValid : first.val < scalarBound)
    (secondValid : second.val < scalarBound) :
    (Cryptopals.Rsa39FirstAcceptedLabel.labelOutputEvent
      (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half scalarBound)
      (Cryptopals.Rsa39ByteSampler.maskedWord 1 half (by positivity))
      256 first).card =
    (Cryptopals.Rsa39FirstAcceptedLabel.labelOutputEvent
      (Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half scalarBound)
      (Cryptopals.Rsa39ByteSampler.maskedWord 1 half (by positivity))
      256 second).card := by
  exact Cryptopals.Rsa39FirstAcceptedLabel.accepted_residue_event_equiprobable
    1 half scalarBound 256 (by decide) (by positivity)
    first second firstValid secondValid

theorem capped_sampler_source_exhaustion
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace (Fin 256 → Fin (1 * (2 * half)))]
    [MeasurableSingletonClass (Fin 256 → Fin (1 * (2 * half)))]
    (draws : Ω → Fin 256 → Fin (1 * (2 * half)))
    (law : HasLaw draws
      (uniformOn (Set.univ : Set (Fin 256 → Fin (1 * (2 * half))))) P) :
    P.real {ω | Cryptopals.Rsa39FirstPrimeLaw.firstGood
      (fun raw => decide (raw.val % (2 * half) < scalarBound))
      (List.ofFn (draws ω)) = none} ≤
        (1 : ℝ) / 2 ^ 256 := by
  exact Cryptopals.Rsa39GeneralSampler.source_upper_bound_exhaustion_probability
    P 1 half scalarBound (by decide) (by positivity)
    scalar_bound_range.1 scalar_bound_range.2 draws law

end Cryptopals.Fault66UniformScalarSampler
