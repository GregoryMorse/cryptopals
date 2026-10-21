import RC4ReferenceGenericMoment
import RC4ReferenceEventPushforward

/-! A table-uniform joint near-event bound for the thirty cookie bytes.
    The reference table remains a parameter; its empirical guards and
    accuracy relative to RC4 are explicit premises. -/
namespace Cryptopals.RC4ReferenceGenericJoint

open Cryptopals.RC4AffinityJoint
open Cryptopals.RC4ReferenceGenericMoment

abbrev Byte := Fin 256

theorem whole_cookie_near_event_of_table_certificate
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin n → Byte)
    (p q : Fin 30 → Byte → ℝ) (mode : Fin 30 → Byte)
    (delta : Fin 255 → Byte)
    (m M epsilon gap distance threshold : ℝ)
    (nonzero : ∀ rival, delta rival ≠ 0)
    (m_positive : 0 < m) (M_positive : 0 < M)
    (epsilon_nonnegative : 0 ≤ epsilon) (gap_nonnegative : 0 ≤ gap)
    (p_nonnegative : ∀ position value, 0 ≤ p position value)
    (q_lower : ∀ position value, m ≤ q position value)
    (q_upper : ∀ position value, q position value ≤ M)
    (q_normalized : ∀ position, (∑ value : Byte, q position value) = 1)
    (p_normalized : ∀ position, (∑ value : Byte, p position value) = 1)
    (close : ∀ position value,
      |p position value - q position value| ≤ epsilon)
    (mode_gap : ∀ position value, value ≠ mode position →
      gap ≤ q position (mode position) - q position value)
    (xor_distance : ∀ position shift,
      (∑ value : Byte,
        |q position (value ^^^ shift) - q position value|) ≤ distance)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      ∃ rival : Fin 255,
        Real.exp (-threshold) ≤
          RC4FixedReferenceTail.referenceRatio
            (q position) (delta rival)
            (sample outcome position)) ≤
      7650 * (Real.exp threshold *
        (1 - (gap ^ 2 / (4 * M) -
          epsilon * distance / (2 * m))) ^ n) := by
  exact (RC4ReferenceEventPushforward.whole_near_reference_event_mass_le_aggregate
    mass nonnegative sample p q delta threshold marginal).trans
    (whole_cookie_near_mass_of_table_certificate p q mode delta
      m M epsilon gap distance n threshold nonzero m_positive M_positive
      epsilon_nonnegative gap_nonnegative p_nonnegative q_lower q_upper
      q_normalized p_normalized close mode_gap xor_distance)

end Cryptopals.RC4ReferenceGenericJoint
