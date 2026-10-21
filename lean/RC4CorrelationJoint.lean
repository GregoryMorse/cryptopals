import RC4CorrelationSampling
import RC4AffinityJoint

/-! Joint whole-cookie event bridge for the exact two-sample correlation
    estimator. Its one-bin concentration and actual RC4 gap are explicit
    premises; no independence between cookie positions is needed. -/
namespace Cryptopals.RC4CorrelationJoint

open Cryptopals.RC4CorrelationSampling

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat
abbrev HistogramIndex := Fin 30 ⊕ Fin 2

noncomputable def eventMass {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (event : Ω → Prop) : ℝ := by
  classical
  exact ∑ outcome : Ω, if event outcome then mass outcome else 0

private theorem event_mass_mono {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (first second : Ω → Prop)
    (included : ∀ outcome, first outcome → second outcome) :
    eventMass mass first ≤ eventMass mass second := by
  classical
  unfold eventMass
  apply Finset.sum_le_sum
  intro outcome _
  by_cases hit : first outcome
  · simp [hit, included outcome hit]
  · by_cases next : second outcome
    · simp [hit, next, nonnegative outcome]
    · simp [hit, next]

private theorem event_mass_le_union {Ω Index : Type*} [Fintype Ω] [Fintype Index]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (events : Index → Ω → Prop) :
    eventMass mass (fun outcome => ∃ index, events index outcome) ≤
      ∑ index : Index, eventMass mass (events index) := by
  classical
  unfold eventMass
  rw [Finset.sum_comm]
  apply Finset.sum_le_sum
  intro outcome _
  by_cases found : ∃ index, events index outcome
  · obtain ⟨index, hit⟩ := found
    have single : mass outcome ≤
        ∑ candidate : Index, if events candidate outcome then mass outcome else 0 := by
      have nonnegative_term : ∀ candidate ∈ (Finset.univ : Finset Index),
          0 ≤ if events candidate outcome then mass outcome else 0 := by
        intro candidate _
        split_ifs <;> simp [nonnegative outcome]
      have := Finset.single_le_sum nonnegative_term (Finset.mem_univ index)
      simpa [hit] using this
    simpa [show ∃ index, events index outcome from ⟨index, hit⟩] using single
  · have nonnegative_sum :
        0 ≤ ∑ candidate : Index,
          if events candidate outcome then mass outcome else 0 := by
      apply Finset.sum_nonneg
      intro candidate _
      split_ifs <;> simp [nonnegative outcome]
    simpa [found] using nonnegative_sum

noncomputable def empirical (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (sampleCount : Nat) (outcome : Ω) : HistogramIndex → Byte → ℝ
  | .inl position => frequency (keyCounts outcome position) sampleCount
  | .inr alignment => frequency (calibrationCounts outcome alignment) sampleCount

def population (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2) :
    HistogramIndex → Byte → ℝ
  | .inl position => p (alignment position)
  | .inr index => p index

def badBin (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (sampleCount : Nat) (epsilon : ℝ) (outcome : Ω) : Prop :=
  ∃ index : HistogramIndex × Byte,
    epsilon < |empirical keyCounts calibrationCounts sampleCount outcome index.1 index.2 -
      population p alignment index.1 index.2|

def wrongOutput (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (alignment : Fin 30 → Fin 2) (plaintext : Fin 30 → Byte)
    (outcome : Ω) : Prop :=
  ∃ position : Fin 30,
    RC4Correlation.winner
      (fun ciphertext => keyCounts outcome position
        (ciphertext ^^^ plaintext position))
      (calibrationCounts outcome (alignment position)) ≠
        plaintext position

def certifiedOutput (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (alignment : Fin 30 → Fin 2) (selected : Ω → Fin 30 → Byte)
    (plaintext : Fin 30 → Byte)
    (n : Nat) (epsilon : ℝ) (outcome : Ω) : Prop :=
  ∀ position : Fin 30, ∀ candidate ≠ selected outcome position,
    observedScore
      (frequency (fun value => keyCounts outcome position
        (value ^^^ plaintext position)) n)
      (frequency (calibrationCounts outcome (alignment position)) n) candidate +
        4 * epsilon <
      observedScore
        (frequency (fun value => keyCounts outcome position
        (value ^^^ plaintext position)) n)
        (frequency (calibrationCounts outcome (alignment position)) n)
        (selected outcome position)

/-- A certified wrong byte forces some observed bin outside its uniform
    concentration radius. This does not assume an RC4 bias gap. -/
theorem certified_wrong_implies_bad_bin
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (selected : Ω → Fin 30 → Byte) (plaintext : Fin 30 → Byte)
    (n : Nat) (epsilon : ℝ) (n_positive : 0 < n)
    (calibration_sum : ∀ outcome index,
      (∑ value : Byte, calibrationCounts outcome index value) = n)
    (p_nonnegative : ∀ index value, 0 ≤ p index value)
    (p_normalized : ∀ index, (∑ value : Byte, p index value) = 1)
    (outcome : Ω)
    (certified : certifiedOutput keyCounts calibrationCounts alignment
      selected plaintext n epsilon outcome)
    (wrong : ∃ position, selected outcome position ≠ plaintext position) :
    badBin keyCounts calibrationCounts p alignment n epsilon outcome := by
  by_contra no_bad
  have close (index : HistogramIndex) (value : Byte) :
      |empirical keyCounts calibrationCounts n outcome index value -
        population p alignment index value| ≤ epsilon := by
    apply le_of_not_gt
    intro too_far
    exact no_bad ⟨(index, value), too_far⟩
  obtain ⟨position, incorrect⟩ := wrong
  have ciphertext_close : ∀ value,
      |frequency (keyCounts outcome position) n value -
        p (alignment position) value| ≤ epsilon := by
    intro value
    simpa [empirical, population] using close (.inl position) value
  have calibration_close : ∀ value,
      |frequency (calibrationCounts outcome (alignment position)) n value -
        p (alignment position) value| ≤ epsilon := by
    intro value
    simpa [empirical, population] using close (.inr (alignment position)) value
  have correct := certified_shifted_byte_correct_of_bin_accuracy
    (p (alignment position)) (keyCounts outcome position)
    (calibrationCounts outcome (alignment position)) n
    (plaintext position) (selected outcome position) epsilon n_positive
    (calibration_sum outcome (alignment position))
    (p_nonnegative (alignment position)) (p_normalized (alignment position))
    ciphertext_close calibration_close (certified position)
  exact incorrect correct

/-- Good bins in all 30 ciphertext histograms and both calibration
    histograms force the entire plaintext, even when positions are correlated. -/
theorem wrong_output_implies_bad_bin
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (plaintext : Fin 30 → Byte) (n : Nat) (epsilon gap : ℝ)
    (n_positive : 0 < n)
    (calibration_sum : ∀ outcome index,
      (∑ value : Byte, calibrationCounts outcome index value) = n)
    (p_nonnegative : ∀ index value, 0 ≤ p index value)
    (p_normalized : ∀ index, (∑ value : Byte, p index value) = 1)
    (population_gap : ∀ index delta, delta ≠ 0 →
      gap ≤ RC4Correlation.populationScore (p index) 0 -
        RC4Correlation.populationScore (p index) delta)
    (large_gap : 4 * epsilon < gap)
    (outcome : Ω)
    (wrong : wrongOutput keyCounts calibrationCounts alignment plaintext outcome) :
    badBin keyCounts calibrationCounts p alignment n epsilon outcome := by
  by_contra no_bad
  have close (index : HistogramIndex) (value : Byte) :
      |empirical keyCounts calibrationCounts n outcome index value -
        population p alignment index value| ≤ epsilon := by
    apply le_of_not_gt
    intro too_far
    exact no_bad ⟨(index, value), too_far⟩
  obtain ⟨position, incorrect⟩ := wrong
  have ciphertext_close : ∀ value,
      |frequency (keyCounts outcome position) n value -
        p (alignment position) value| ≤ epsilon := by
    intro value
    simpa [empirical, population] using close (.inl position) value
  have calibration_close : ∀ value,
      |frequency (calibrationCounts outcome (alignment position)) n value -
        p (alignment position) value| ≤ epsilon := by
    intro value
    simpa [empirical, population] using close (.inr (alignment position)) value
  have correct := shifted_winner_correct_of_bin_accuracy
    (p (alignment position)) (keyCounts outcome position)
    (calibrationCounts outcome (alignment position)) n n (plaintext position)
    epsilon gap n_positive n_positive
    (calibration_sum outcome (alignment position))
    (p_nonnegative (alignment position)) (p_normalized (alignment position))
    ciphertext_close calibration_close (population_gap (alignment position))
    large_gap
  exact incorrect correct

/-- The only probabilistic premise here is a common one-bin tail bound.
    Summing over 32 × 256 bins needs no cross-position independence. -/
theorem whole_cookie_wrong_mass_bound
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (mass_nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (plaintext : Fin 30 → Byte) (n : Nat) (epsilon gap tail : ℝ)
    (n_positive : 0 < n)
    (calibration_sum : ∀ outcome index,
      (∑ value : Byte, calibrationCounts outcome index value) = n)
    (p_nonnegative : ∀ index value, 0 ≤ p index value)
    (p_normalized : ∀ index, (∑ value : Byte, p index value) = 1)
    (population_gap : ∀ index delta, delta ≠ 0 →
      gap ≤ RC4Correlation.populationScore (p index) 0 -
        RC4Correlation.populationScore (p index) delta)
    (large_gap : 4 * epsilon < gap)
    (bin_tail : ∀ index : HistogramIndex × Byte,
      eventMass mass (fun outcome =>
        epsilon < |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
          population p alignment index.1 index.2|) ≤ tail) :
    eventMass mass (wrongOutput keyCounts calibrationCounts alignment plaintext) ≤
      8192 * tail := by
  let binEvent : HistogramIndex × Byte → Ω → Prop :=
    fun index outcome => epsilon <
      |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
        population p alignment index.1 index.2|
  calc
    eventMass mass (wrongOutput keyCounts calibrationCounts alignment plaintext) ≤
        eventMass mass (fun outcome => ∃ index, binEvent index outcome) := by
      apply event_mass_mono mass mass_nonnegative
      intro outcome wrong
      exact wrong_output_implies_bad_bin keyCounts calibrationCounts p alignment
        plaintext n epsilon gap n_positive calibration_sum p_nonnegative
        p_normalized population_gap large_gap outcome wrong
    _ ≤ ∑ index : HistogramIndex × Byte, eventMass mass (binEvent index) :=
      event_mass_le_union mass mass_nonnegative binEvent
    _ ≤ ∑ _index : HistogramIndex × Byte, tail := by
      apply Finset.sum_le_sum
      intro index _
      exact bin_tail index
    _ = 8192 * tail := by
      norm_num [HistogramIndex]

theorem whole_cookie_wrong_mass_128
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (mass_nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (keyCounts : Ω → Fin 30 → Histogram)
    (calibrationCounts : Ω → Fin 2 → Histogram)
    (p : Fin 2 → Byte → ℝ) (alignment : Fin 30 → Fin 2)
    (plaintext : Fin 30 → Byte) (n : Nat) (epsilon gap tail : ℝ)
    (n_positive : 0 < n)
    (calibration_sum : ∀ outcome index,
      (∑ value : Byte, calibrationCounts outcome index value) = n)
    (p_nonnegative : ∀ index value, 0 ≤ p index value)
    (p_normalized : ∀ index, (∑ value : Byte, p index value) = 1)
    (population_gap : ∀ index delta, delta ≠ 0 →
      gap ≤ RC4Correlation.populationScore (p index) 0 -
        RC4Correlation.populationScore (p index) delta)
    (large_gap : 4 * epsilon < gap)
    (bin_tail : ∀ index : HistogramIndex × Byte,
      eventMass mass (fun outcome =>
        epsilon < |empirical keyCounts calibrationCounts n outcome index.1 index.2 -
          population p alignment index.1 index.2|) ≤ tail)
    (budget : 8192 * tail ≤ (2 : ℝ) ^ (-128 : ℤ)) :
    eventMass mass (wrongOutput keyCounts calibrationCounts alignment plaintext) ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  exact (whole_cookie_wrong_mass_bound mass mass_nonnegative keyCounts
    calibrationCounts p alignment plaintext n epsilon gap tail n_positive
    calibration_sum p_nonnegative p_normalized population_gap large_gap bin_tail).trans
    budget

end Cryptopals.RC4CorrelationJoint
