import RC4ReferenceGenericHost
import RC4ReferenceHostDecision
import RC4ReferenceHostSelector

/-! The host first-maximum selector and margin certificate, with a reference
    table supplied as data rather than hard-coded to the published counts. -/
namespace Cryptopals.RC4ReferenceGenericRecovery

open Cryptopals.RC4AffinityJoint

abbrev Byte := Fin 256

def ciphertextCounts {n : Nat}
    (sample : Fin 30 → Fin n → Byte)
    (cookie : Fin 30 → Byte) (position : Fin 30) : Byte → Nat :=
  RC4Likelihood.shifted (RC4SampleHist.histogram (sample position))
    (cookie position)

def selected {n : Nat}
    (sample : Fin 30 → Fin n → Byte)
    (cookie : Fin 30 → Byte)
    (referenceCount : Fin 30 → Byte → Nat)
    (position : Fin 30) : Byte :=
  RC4ReferenceHostSelector.winner
    (ciphertextCounts sample cookie position)
    (referenceCount position)

/-- Either an incorrect selected cookie byte or a missing host margin
    forces a near rival for the true byte in its keystream histogram. -/
theorem wrong_or_no_certificate_le_missing_margin
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin n → Byte)
    (cookie : Fin 30 → Byte)
    (referenceCount : Fin 30 → Byte → Nat) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      selected (sample outcome) cookie referenceCount position ≠
          cookie position ∨
        ¬ RC4ReferenceHostDecision.certificate
          (ciphertextCounts (sample outcome) cookie position)
          (referenceCount position) n
          (selected (sample outcome) cookie referenceCount position)) ≤
      eventMass mass (fun outcome => ∃ position : Fin 30,
        ∃ delta : Byte, delta ≠ 0 ∧
          RC4ReferenceIntegerModel.hostScore
              (RC4SampleHist.histogram (sample outcome position))
              (referenceCount position) 0 ≤
            RC4ReferenceIntegerModel.hostScore
              (RC4SampleHist.histogram (sample outcome position))
              (referenceCount position) delta +
                2 * (n : Int) * 8193) := by
  apply event_mass_mono mass nonnegative
  intro outcome missing
  obtain ⟨position, bad⟩ := missing
  have maximal (candidate : Byte) :
      RC4ReferenceIntegerModel.hostScore
          (ciphertextCounts (sample outcome) cookie position)
          (referenceCount position) candidate ≤
        RC4ReferenceIntegerModel.hostScore
          (ciphertextCounts (sample outcome) cookie position)
          (referenceCount position)
          (selected (sample outcome) cookie referenceCount position) := by
    exact RC4ReferenceHostSelector.winner_max
      (ciphertextCounts (sample outcome) cookie position)
      (referenceCount position) candidate
  have covered := RC4ReferenceHostDecision.wrong_or_no_certificate_covered
    (RC4SampleHist.histogram (sample outcome position))
    (referenceCount position) (cookie position)
    (selected (sample outcome) cookie referenceCount position)
    n maximal bad
  exact ⟨position, covered⟩

/-- A complete conditional output theorem for an arbitrary guarded
    reference table. The explicit budget covers both wrong output and
    missing certificate. Establishing that a fresh table passes the guards
    under the exact RC4 key law is a separate statistical obligation. -/
theorem guarded_wrong_or_no_certificate_129
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin n → Byte)
    (cookie : Fin 30 → Byte)
    (referenceCount : Fin 30 → Byte → Nat)
    (p : Fin 30 → Byte → ℝ) (mode : Fin 30 → Byte)
    (m M epsilon gap distance : ℝ)
    (m_positive : 0 < m) (M_positive : 0 < M)
    (epsilon_nonnegative : 0 ≤ epsilon) (gap_nonnegative : 0 ≤ gap)
    (p_nonnegative : ∀ position value, 0 ≤ p position value)
    (q_lower : ∀ position value,
      m ≤ RC4ReferenceGenericHost.normalizedTable referenceCount position value)
    (q_upper : ∀ position value,
      RC4ReferenceGenericHost.normalizedTable referenceCount position value ≤ M)
    (bin_lower : ∀ position value,
      (137000000000 : ℝ) ≤ referenceCount position value)
    (bin_upper : ∀ position value,
      (referenceCount position value : ℝ) ≤ 143000000000)
    (q_normalized : ∀ position,
      (∑ value : Byte,
        RC4ReferenceGenericHost.normalizedTable referenceCount position value) = 1)
    (p_normalized : ∀ position,
      (∑ value : Byte, p position value) = 1)
    (close : ∀ position value,
      |p position value -
        RC4ReferenceGenericHost.normalizedTable referenceCount position value| ≤
          epsilon)
    (mode_gap : ∀ position value, value ≠ mode position →
      gap ≤ RC4ReferenceGenericHost.normalizedTable
          referenceCount position (mode position) -
        RC4ReferenceGenericHost.normalizedTable referenceCount position value)
    (xor_distance : ∀ position shift,
      (∑ value : Byte,
        |RC4ReferenceGenericHost.normalizedTable
            referenceCount position (value ^^^ shift) -
          RC4ReferenceGenericHost.normalizedTable
            referenceCount position value|) ≤ distance)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples)
    (budget : 7650 * (Real.exp (2 * (n : ℝ) *
        ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)) *
        (1 - (gap ^ 2 / (4 * M) -
          epsilon * distance / (2 * m))) ^ n) ≤
        (1 / 2 : ℝ) ^ 129) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      selected (sample outcome) cookie referenceCount position ≠
          cookie position ∨
        ¬ RC4ReferenceHostDecision.certificate
          (ciphertextCounts (sample outcome) cookie position)
          (referenceCount position) n
          (selected (sample outcome) cookie referenceCount position)) ≤
      (1 / 2 : ℝ) ^ 129 := by
  exact (wrong_or_no_certificate_le_missing_margin mass nonnegative
    sample cookie referenceCount).trans
    ((RC4ReferenceGenericHost.whole_cookie_host_margin_of_table_certificate
      mass nonnegative sample referenceCount p mode
      m M epsilon gap distance m_positive M_positive
      epsilon_nonnegative gap_nonnegative p_nonnegative q_lower q_upper
      bin_lower bin_upper q_normalized p_normalized close mode_gap
      xor_distance marginal).trans budget)

end Cryptopals.RC4ReferenceGenericRecovery
