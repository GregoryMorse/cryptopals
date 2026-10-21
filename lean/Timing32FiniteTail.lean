import Timing32JitterCount

/-! Finite one-pair timing-noise event, before the independent-sample median
concentration step. The sample space has `361 * 8001²` equally likely points. -/
namespace Cryptopals.NoisyTimingBudget

open Finset

def timingPairSpace : Finset ((ℕ × ℕ) × (Σ _ : ℕ, ℕ)) :=
  outlierPairSpace.product (jitterPairSpace 8001)

def lowerTailEvent : Finset ((ℕ × ℕ) × (Σ _ : ℕ, ℕ)) :=
  timingPairSpace.filter fun sample =>
    pairedNoise ((sample.2.1 : ℤ) - 4000) ((sample.2.2 : ℤ) - 4000)
      (outlierValue sample.1.1) (outlierValue sample.1.2) ≤ -2500

theorem lower_tail_event_decomposition :
    lowerTailEvent =
      negativeOutlierPairs.product (jitterPairSpace 8001) ∪
      neutralOutlierPairs.product (negativeJitterEvent 8001 2497) := by
  ext sample
  obtain ⟨⟨a, b⟩, ⟨u, v⟩⟩ := sample
  by_cases hu : u < 8001
  · by_cases hv : v < 8001
    · simp [lowerTailEvent, timingPairSpace, outlierPairSpace,
        jitterPairSpace, negativeJitterEvent, negativeOutlierPairs,
        neutralOutlierPairs, hu, hv,
        lower_tail_branch_characterization u v a b hu hv]
      omega
    · simp [lowerTailEvent, timingPairSpace, jitterPairSpace,
        negativeJitterEvent, hu, hv]
  · simp [lowerTailEvent, timingPairSpace, jitterPairSpace,
      negativeJitterEvent, hu]
    omega

theorem timing_pair_space_card : timingPairSpace.card = 23109776361 := by
  simp [timingPairSpace, outlier_pair_space_card, jitter_pair_space_card]

theorem lower_tail_event_card : lowerTailEvent.card = 6075960018 := by
  have disjointOutliers : Disjoint negativeOutlierPairs neutralOutlierPairs := by
    apply disjoint_left.mpr
    intro pair hn hz
    have hn' := (mem_filter.mp hn).2
    have hz' := (mem_filter.mp hz).2
    exact hn'.1 (hz'.mpr hn'.2)
  have disjoint : Disjoint
      (negativeOutlierPairs.product (jitterPairSpace 8001))
      (neutralOutlierPairs.product (negativeJitterEvent 8001 2497)) := by
    exact disjoint_product.mpr (Or.inl disjointOutliers)
  rw [lower_tail_event_decomposition, card_union_of_disjoint disjoint]
  rw [Finset.product_eq_sprod, Finset.product_eq_sprod]
  rw [Finset.card_product negativeOutlierPairs (jitterPairSpace 8001),
    Finset.card_product neutralOutlierPairs (negativeJitterEvent 8001 2497),
    negative_outlier_pairs_card, neutral_outlier_pairs_card,
    jitter_pair_space_card, negative_jitter_event_card,
    negative_jitter_2497_pairs]

theorem lower_tail_probability_exact :
    (lowerTailEvent.card : ℚ) / timingPairSpace.card =
      2025320006 / 7703258787 := by
  rw [lower_tail_event_card, timing_pair_space_card]
  norm_num

def upperTailEvent : Finset ((ℕ × ℕ) × (Σ _ : ℕ, ℕ)) :=
  timingPairSpace.filter fun sample =>
    2500 ≤ pairedNoise ((sample.2.1 : ℤ) - 4000) ((sample.2.2 : ℤ) - 4000)
      (outlierValue sample.1.1) (outlierValue sample.1.2)

def positiveJitterEvent : Finset (Σ _ : ℕ, ℕ) :=
  (jitterPairSpace 8001).filter fun pair => pair.2 + 2503 ≤ pair.1

private def jitterSwap (pair : Σ _ : ℕ, ℕ) : Σ _ : ℕ, ℕ :=
  ⟨pair.2, pair.1⟩

set_option linter.constructorNameAsVariable false in
theorem positive_jitter_event_card :
    positiveJitterEvent.card = 15116751 := by
  have bijective : Function.Bijective jitterSwap := by
    constructor
    · intro a b equal
      cases a with
      | mk av ax =>
        cases b with
        | mk bv bx =>
          simp [jitterSwap] at equal
          simp [equal.1, equal.2]
    · intro pair
      exact ⟨jitterSwap pair, by cases pair; rfl⟩
  have same : positiveJitterEvent.card =
      (negativeJitterEvent 8001 2503).card := by
    apply Finset.card_bijective jitterSwap bijective
    intro pair
    constructor
    · intro member
      simp only [positiveJitterEvent, Finset.mem_filter, jitterPairSpace,
        Finset.mem_sigma, mem_range] at member
      simp only [negativeJitterEvent, jitterSwap, Finset.mem_sigma,
        mem_range, mem_Ico]
      omega
    · intro member
      simp only [negativeJitterEvent, jitterSwap, Finset.mem_sigma,
        mem_range, mem_Ico] at member
      simp only [positiveJitterEvent, Finset.mem_filter, jitterPairSpace,
        Finset.mem_sigma, mem_range]
      omega
  rw [same, negative_jitter_event_card, negative_jitter_2503_pairs]

theorem upper_tail_event_decomposition :
    upperTailEvent =
      positiveOutlierPairs.product (jitterPairSpace 8001) ∪
      neutralOutlierPairs.product positiveJitterEvent := by
  ext sample
  obtain ⟨⟨a, b⟩, ⟨u, v⟩⟩ := sample
  by_cases hu : u < 8001
  · by_cases hv : v < 8001
    · simp [upperTailEvent, timingPairSpace, outlierPairSpace,
        jitterPairSpace, positiveJitterEvent, positiveOutlierPairs,
        neutralOutlierPairs, hu, hv,
        upper_tail_branch_characterization u v a b hu hv]
      omega
    · simp [upperTailEvent, timingPairSpace, jitterPairSpace,
        positiveJitterEvent, hu, hv]
  · simp [upperTailEvent, timingPairSpace, jitterPairSpace,
      positiveJitterEvent, hu]

theorem upper_tail_event_card : upperTailEvent.card = 6065232093 := by
  have disjointOutliers : Disjoint positiveOutlierPairs neutralOutlierPairs := by
    apply disjoint_left.mpr
    intro pair hp hn
    have hp' := (mem_filter.mp hp).2
    have hn' := (mem_filter.mp hn).2
    exact hp'.2 (hn'.mp hp'.1)
  have disjoint : Disjoint
      (positiveOutlierPairs.product (jitterPairSpace 8001))
      (neutralOutlierPairs.product positiveJitterEvent) := by
    exact disjoint_product.mpr (Or.inl disjointOutliers)
  rw [upper_tail_event_decomposition, card_union_of_disjoint disjoint]
  rw [Finset.product_eq_sprod, Finset.product_eq_sprod]
  rw [Finset.card_product positiveOutlierPairs (jitterPairSpace 8001),
    Finset.card_product neutralOutlierPairs positiveJitterEvent,
    positive_outlier_pairs_card, neutral_outlier_pairs_card,
    jitter_pair_space_card, positive_jitter_event_card]

theorem upper_tail_probability_exact :
    (upperTailEvent.card : ℚ) / timingPairSpace.card =
      673914677 / 2567752929 := by
  rw [upper_tail_event_card, timing_pair_space_card]
  norm_num

end Cryptopals.NoisyTimingBudget
