import RC4FixedReferenceTail
import RC4AffinityGap

/-! A reference-table certificate that is uniform in the table itself.
    This allows a future fresh calibration sample to select its own weights,
    provided its observable mode gap and XOR distances pass the guards. -/
namespace Cryptopals.RC4ReferenceGenericMoment

open Cryptopals.RC4Affinity Cryptopals.RC4AffinityGap
  Cryptopals.RC4FixedReference

abbrev Byte := Fin 256

/-- A strong empirical mode, a cap on each reference bin, and a cap on every
    XOR-shift distance yield a uniform moment loss despite per-bin error in
    the true distribution. All quantities are observable except `close`. -/
theorem moment_bound_of_table_certificate
    (p q : Byte → ℝ) (mode delta : Byte)
    (m M epsilon gap distance : ℝ)
    (nonzero : delta ≠ 0)
    (m_positive : 0 < m) (M_positive : 0 < M)
    (epsilon_nonnegative : 0 ≤ epsilon) (gap_nonnegative : 0 ≤ gap)
    (q_lower : ∀ value, m ≤ q value)
    (q_upper : ∀ value, q value ≤ M)
    (q_normalized : (∑ value : Byte, q value) = 1)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (close : ∀ value, |p value - q value| ≤ epsilon)
    (mode_gap : ∀ value, value ≠ mode → gap ≤ q mode - q value)
    (xor_distance :
      (∑ value : Byte, |q (value ^^^ delta) - q value|) ≤ distance) :
    scoreMoment p q delta ≤
      1 - (gap ^ 2 / (4 * M) - epsilon * distance / (2 * m)) := by
  have distinct : mode ≠ mode ^^^ delta := by
    intro fixed
    have h := congrArg (fun value : Byte => mode ^^^ value) fixed
    have twice : mode ^^^ (mode ^^^ delta) = delta :=
      RC4Core.xor_left_twice mode delta
    rw [twice, Fin.xor_self] at h
    exact nonzero h.symm
  have q_nonnegative (value : Byte) : 0 ≤ q value :=
    le_trans (le_of_lt m_positive) (q_lower value)
  have pair := affinity_gap_of_pair q q_nonnegative q_normalized
    delta mode distinct M M_positive q_upper
  have separation := mode_gap (mode ^^^ delta) distinct.symm
  have square : gap ^ 2 ≤ (q mode - q (mode ^^^ delta)) ^ 2 := by
    nlinarith
  have affinity_upper : affinity q delta ≤ 1 - gap ^ 2 / (4 * M) := by
    have product : gap ^ 2 ≤ (1 - affinity q delta) * (4 * M) := by
      nlinarith [pair]
    have lower : gap ^ 2 / (4 * M) ≤ 1 - affinity q delta :=
      (div_le_iff₀ (by positivity : 0 < 4 * M)).mpr
        product
    linarith
  have moment := fixed_reference_moment_bound p q delta m epsilon
    m_positive epsilon_nonnegative q_lower p_normalized q_normalized close
  have correction_nonnegative : 0 ≤ epsilon / (2 * m) := by positivity
  have distance_bound := mul_le_mul_of_nonneg_left xor_distance
    correction_nonnegative
  have correction_eq : epsilon / (2 * m) * distance =
      epsilon * distance / (2 * m) := by ring
  linarith

/-- A table passing the positive-loss guard has an exponentially decaying
    wrong-candidate moment for every nonzero XOR displacement. -/
theorem moment_strict_of_table_certificate
    (p q : Byte → ℝ) (mode delta : Byte)
    (m M epsilon gap distance : ℝ)
    (nonzero : delta ≠ 0)
    (m_positive : 0 < m) (M_positive : 0 < M)
    (epsilon_nonnegative : 0 ≤ epsilon) (gap_nonnegative : 0 ≤ gap)
    (q_lower : ∀ value, m ≤ q value)
    (q_upper : ∀ value, q value ≤ M)
    (q_normalized : (∑ value : Byte, q value) = 1)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (close : ∀ value, |p value - q value| ≤ epsilon)
    (mode_gap : ∀ value, value ≠ mode → gap ≤ q mode - q value)
    (xor_distance :
      (∑ value : Byte, |q (value ^^^ delta) - q value|) ≤ distance)
    (positive_loss : epsilon * distance / (2 * m) < gap ^ 2 / (4 * M)) :
    scoreMoment p q delta < 1 := by
  have bound := moment_bound_of_table_certificate p q mode delta
    m M epsilon gap distance nonzero m_positive M_positive
    epsilon_nonnegative gap_nonnegative q_lower q_upper q_normalized
    p_normalized close mode_gap xor_distance
  linarith

/-- The same observable table guards give the independent-sample tail used
    by the cookie-recovery union bound. The real-law closeness premise and
    eventual guard-passing probability remain separate obligations. -/
theorem wrong_rival_tail_of_table_certificate
    (p q : Byte → ℝ) (mode delta : Byte)
    (m M epsilon gap distance : ℝ) (n : Nat)
    (nonzero : delta ≠ 0)
    (m_positive : 0 < m) (M_positive : 0 < M)
    (epsilon_nonnegative : 0 ≤ epsilon) (gap_nonnegative : 0 ≤ gap)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (q_lower : ∀ value, m ≤ q value)
    (q_upper : ∀ value, q value ≤ M)
    (q_normalized : (∑ value : Byte, q value) = 1)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (close : ∀ value, |p value - q value| ≤ epsilon)
    (mode_gap : ∀ value, value ≠ mode → gap ≤ q mode - q value)
    (xor_distance :
      (∑ value : Byte, |q (value ^^^ delta) - q value|) ≤ distance) :
    RC4FixedReferenceTail.referenceBadMass p q delta n ≤
      (1 - (gap ^ 2 / (4 * M) - epsilon * distance / (2 * m))) ^ n := by
  have bound := moment_bound_of_table_certificate p q mode delta
    m M epsilon gap distance nonzero m_positive M_positive
    epsilon_nonnegative gap_nonnegative q_lower q_upper q_normalized
    p_normalized close mode_gap xor_distance
  have moment_nonnegative : 0 ≤ scoreMoment p q delta := by
    unfold scoreMoment
    exact Finset.sum_nonneg (fun value _ =>
      mul_nonneg (p_nonnegative value) (Real.sqrt_nonneg _))
  calc
    _ ≤ (scoreMoment p q delta) ^ n :=
      RC4FixedReferenceTail.reference_bad_mass_le_moment_pow
        p q delta n p_nonnegative
    _ ≤ (1 - (gap ^ 2 / (4 * M) -
        epsilon * distance / (2 * m))) ^ n :=
      pow_le_pow_left₀ moment_nonnegative bound n

/-- One conservative observable table certificate may be shared across all
    thirty cookie bytes. Alignment runs and positions need not be mutually
    independent for the final union; each position only needs the same
    independent-sample marginal used by `referenceBadMass`. -/
theorem whole_cookie_rival_mass_of_table_certificate
    (p q : Fin 30 → Byte → ℝ) (mode : Fin 30 → Byte)
    (delta : Fin 255 → Byte)
    (m M epsilon gap distance : ℝ) (n : Nat)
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
        |q position (value ^^^ shift) - q position value|) ≤ distance) :
    (∑ position : Fin 30, ∑ rival : Fin 255,
      RC4FixedReferenceTail.referenceBadMass
        (p position) (q position) (delta rival) n) ≤
      7650 * (1 - (gap ^ 2 / (4 * M) -
        epsilon * distance / (2 * m))) ^ n := by
  apply RC4FixedReferenceTail.aggregate_reference_bad_mass_bound
  intro position rival
  exact wrong_rival_tail_of_table_certificate
    (p position) (q position) (mode position) (delta rival)
    m M epsilon gap distance n (nonzero rival) m_positive M_positive
    epsilon_nonnegative gap_nonnegative (p_nonnegative position)
    (q_lower position) (q_upper position) (q_normalized position)
    (p_normalized position) (close position) (mode_gap position)
    (xor_distance position (delta rival))

/-- A relaxed likelihood comparison absorbs the finite host-score margin
    and retains an exponential tail for any guarded reference table. -/
theorem near_rival_tail_of_table_certificate
    (p q : Byte → ℝ) (mode delta : Byte)
    (m M epsilon gap distance : ℝ) (n : Nat) (threshold : ℝ)
    (nonzero : delta ≠ 0)
    (m_positive : 0 < m) (M_positive : 0 < M)
    (epsilon_nonnegative : 0 ≤ epsilon) (gap_nonnegative : 0 ≤ gap)
    (p_nonnegative : ∀ value, 0 ≤ p value)
    (q_lower : ∀ value, m ≤ q value)
    (q_upper : ∀ value, q value ≤ M)
    (q_normalized : (∑ value : Byte, q value) = 1)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (close : ∀ value, |p value - q value| ≤ epsilon)
    (mode_gap : ∀ value, value ≠ mode → gap ≤ q mode - q value)
    (xor_distance :
      (∑ value : Byte, |q (value ^^^ delta) - q value|) ≤ distance) :
    RC4FixedReferenceTail.referenceNearBadMass
        p q delta n threshold ≤
      Real.exp threshold *
        (1 - (gap ^ 2 / (4 * M) -
          epsilon * distance / (2 * m))) ^ n := by
  have bound := moment_bound_of_table_certificate p q mode delta
    m M epsilon gap distance nonzero m_positive M_positive
    epsilon_nonnegative gap_nonnegative q_lower q_upper q_normalized
    p_normalized close mode_gap xor_distance
  have moment_nonnegative : 0 ≤ scoreMoment p q delta := by
    unfold scoreMoment
    exact Finset.sum_nonneg (fun value _ =>
      mul_nonneg (p_nonnegative value) (Real.sqrt_nonneg _))
  calc
    _ ≤ Real.exp threshold * (scoreMoment p q delta) ^ n :=
      RC4FixedReferenceTail.reference_near_bad_mass_le_moment_pow
        p q delta n threshold p_nonnegative
    _ ≤ Real.exp threshold *
        (1 - (gap ^ 2 / (4 * M) -
          epsilon * distance / (2 * m))) ^ n := by
      exact mul_le_mul_of_nonneg_left
        (pow_le_pow_left₀ moment_nonnegative bound n)
        (Real.exp_pos threshold).le

/-- The corresponding thirty-position near-event sum absorbs finite
    integer-score error once the host margin-to-ideal-near bridge is used. -/
theorem whole_cookie_near_mass_of_table_certificate
    (p q : Fin 30 → Byte → ℝ) (mode : Fin 30 → Byte)
    (delta : Fin 255 → Byte)
    (m M epsilon gap distance : ℝ) (n : Nat) (threshold : ℝ)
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
        |q position (value ^^^ shift) - q position value|) ≤ distance) :
    (∑ position : Fin 30, ∑ rival : Fin 255,
      RC4FixedReferenceTail.referenceNearBadMass
        (p position) (q position) (delta rival) n threshold) ≤
      7650 * (Real.exp threshold *
        (1 - (gap ^ 2 / (4 * M) -
          epsilon * distance / (2 * m))) ^ n) := by
  apply RC4FixedReferenceTail.aggregate_near_reference_bad_mass_bound
  intro position rival
  exact near_rival_tail_of_table_certificate
    (p position) (q position) (mode position) (delta rival)
    m M epsilon gap distance n threshold (nonzero rival)
    m_positive M_positive epsilon_nonnegative gap_nonnegative
    (p_nonnegative position) (q_lower position) (q_upper position)
    (q_normalized position) (p_normalized position) (close position)
    (mode_gap position) (xor_distance position (delta rival))

end Cryptopals.RC4ReferenceGenericMoment
