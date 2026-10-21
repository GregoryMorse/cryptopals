import RC4ReferenceGenericJoint
import RC4ReferenceHostMarginBridge
import RC4ReferenceNearMarginBridge

/-! The source-shaped integer margin is covered by a near-likelihood event
    for any reference table whose bins pass the numerical guard. -/
namespace Cryptopals.RC4ReferenceGenericHost

open Cryptopals.RC4AffinityJoint

abbrev Byte := Fin 256

noncomputable def normalizedTable
    (referenceCount : Fin 30 → Byte → Nat)
    (position : Fin 30) (value : Byte) : ℝ :=
  (referenceCount position value : ℝ) /
    RC4ReferenceCounts.sampleCount

theorem bounded_host_margin_implies_near_ratio
    (referenceCount : Byte → Nat) {n : Nat}
    (sample : Fin n → Byte) (delta : Byte)
    (bin_lower : ∀ value, (137000000000 : ℝ) ≤ referenceCount value)
    (bin_upper : ∀ value, (referenceCount value : ℝ) ≤ 143000000000)
    (small : RC4ReferenceIntegerModel.hostScore
        (RC4SampleHist.histogram sample) referenceCount 0 ≤
      RC4ReferenceIntegerModel.hostScore
        (RC4SampleHist.histogram sample) referenceCount delta +
        2 * (n : Int) * 8193) :
    Real.exp (-(2 * (n : ℝ) *
        ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96))) ≤
      RC4FixedReferenceTail.referenceRatio
        (fun value => (referenceCount value : ℝ) /
          RC4ReferenceCounts.sampleCount) delta sample := by
  let q : Byte → ℝ := fun value =>
    (referenceCount value : ℝ) / RC4ReferenceCounts.sampleCount
  let approximate :=
    RC4ReferenceHostMarginBridge.normalizedApproximate referenceCount
  have positive (value : Byte) : 0 < q value := by
    dsimp [q]
    have count_positive : (0 : ℝ) < referenceCount value := by
      linarith [bin_lower value]
    exact div_pos count_positive (by norm_num [RC4ReferenceCounts.sampleCount])
  have weight_error (value : Byte) :
      |Real.log (q value) - approximate value| ≤
        (1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96 :=
    RC4ReferenceNormalizedWeight.bounded_normalized_weight_error
      (referenceCount value) (bin_lower value) (bin_upper value)
  have near :=
    RC4ReferenceHostMarginBridge.small_host_margin_implies_normalized_margin
      (RC4SampleHist.histogram sample) referenceCount n delta
      (RC4SampleHist.histogram_sum sample) small
  exact RC4ReferenceNearMarginBridge.small_true_margin_implies_near_ratio
    q approximate ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)
    sample delta positive weight_error near

/-- Every missing true-byte integer margin is covered by the generic near
    event. The resulting bound applies to a variable guarded reference
    table, and allows correlation across the thirty cookie positions. -/
theorem whole_cookie_host_margin_of_table_certificate
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin n → Byte)
    (referenceCount : Fin 30 → Byte → Nat)
    (p : Fin 30 → Byte → ℝ) (mode : Fin 30 → Byte)
    (m M epsilon gap distance : ℝ)
    (m_positive : 0 < m) (M_positive : 0 < M)
    (epsilon_nonnegative : 0 ≤ epsilon) (gap_nonnegative : 0 ≤ gap)
    (p_nonnegative : ∀ position value, 0 ≤ p position value)
    (q_lower : ∀ position value,
      m ≤ normalizedTable referenceCount position value)
    (q_upper : ∀ position value,
      normalizedTable referenceCount position value ≤ M)
    (bin_lower : ∀ position value,
      (137000000000 : ℝ) ≤ referenceCount position value)
    (bin_upper : ∀ position value,
      (referenceCount position value : ℝ) ≤ 143000000000)
    (q_normalized : ∀ position,
      (∑ value : Byte, normalizedTable referenceCount position value) = 1)
    (p_normalized : ∀ position,
      (∑ value : Byte, p position value) = 1)
    (close : ∀ position value,
      |p position value - normalizedTable referenceCount position value| ≤ epsilon)
    (mode_gap : ∀ position value, value ≠ mode position →
      gap ≤ normalizedTable referenceCount position (mode position) -
        normalizedTable referenceCount position value)
    (xor_distance : ∀ position shift,
      (∑ value : Byte,
        |normalizedTable referenceCount position (value ^^^ shift) -
          normalizedTable referenceCount position value|) ≤ distance)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      ∃ delta : Byte, delta ≠ 0 ∧
        RC4ReferenceIntegerModel.hostScore
            (RC4SampleHist.histogram (sample outcome position))
            (referenceCount position) 0 ≤
          RC4ReferenceIntegerModel.hostScore
            (RC4SampleHist.histogram (sample outcome position))
            (referenceCount position) delta +
              2 * (n : Int) * 8193) ≤
      7650 * (Real.exp (2 * (n : ℝ) *
        ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96)) *
        (1 - (gap ^ 2 / (4 * M) -
          epsilon * distance / (2 * m))) ^ n) := by
  have covered (outcome : Ω) (missing : ∃ position : Fin 30,
      ∃ delta : Byte, delta ≠ 0 ∧
        RC4ReferenceIntegerModel.hostScore
            (RC4SampleHist.histogram (sample outcome position))
            (referenceCount position) 0 ≤
          RC4ReferenceIntegerModel.hostScore
            (RC4SampleHist.histogram (sample outcome position))
            (referenceCount position) delta +
              2 * (n : Int) * 8193) :
      ∃ position : Fin 30, ∃ rival : Fin 255,
        Real.exp (-(2 * (n : ℝ) *
          ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96))) ≤
          RC4FixedReferenceTail.referenceRatio
            (normalizedTable referenceCount position) (Fin.succ rival)
            (sample outcome position) := by
    obtain ⟨position, delta, nonzero, small⟩ := missing
    obtain ⟨rival, equal⟩ := Fin.exists_succ_eq_of_ne_zero nonzero
    refine ⟨position, rival, ?_⟩
    have h := bounded_host_margin_implies_near_ratio
      (referenceCount position) (sample outcome position) delta
      (bin_lower position) (bin_upper position) small
    change Real.exp (-(2 * (n : ℝ) *
        ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96))) ≤
      RC4FixedReferenceTail.referenceRatio
        (fun value => (referenceCount position value : ℝ) /
          RC4ReferenceCounts.sampleCount)
        (Fin.succ rival) (sample outcome position)
    simpa only [equal] using h
  exact (event_mass_mono mass nonnegative _ _ covered).trans
    (RC4ReferenceGenericJoint.whole_cookie_near_event_of_table_certificate
      mass nonnegative sample p (normalizedTable referenceCount) mode
      Fin.succ m M epsilon gap distance
      (2 * (n : ℝ) * ((1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96))
      (fun rival => Fin.succ_ne_zero rival)
      m_positive M_positive epsilon_nonnegative gap_nonnegative
      p_nonnegative q_lower q_upper q_normalized p_normalized close
      mode_gap xor_distance marginal)

end Cryptopals.RC4ReferenceGenericHost
