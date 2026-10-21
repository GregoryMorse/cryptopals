import Mathlib.Algebra.BigOperators.Intervals
import Mathlib.Data.Finset.Sigma
import Mathlib.Order.Interval.Finset.Nat
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum

/-! Exact triangular count for the difference of two uniform integer jitters. -/
namespace Cryptopals.NoisyTimingBudget

open Finset

private theorem descending_sum_twice (m : ℕ) :
    2 * (range m).sum (fun x => m - x) = m * (m + 1) := by
  induction m with
  | zero => simp
  | succ m ih =>
    have h : (range m).sum (fun x => (m + 1) - x) =
        (range m).sum (fun x => m - x) + m := by
      calc
        _ = (range m).sum (fun x => (m - x) + 1) := by
          refine sum_congr rfl ?_
          intro x hx
          have hxm : x < m := mem_range.mp hx
          omega
        _ = (range m).sum (fun x => m - x) + m := by
          simp [sum_add_distrib]
    rw [Finset.sum_range_succ, h]
    have hlast : m + 1 - m = 1 := by omega
    rw [hlast]
    nlinarith

/-- For independent uniform values in `0..n-1`, the negative-difference
    event `x + gap ≤ y` has this many pairs. The summands count the eligible
    `y` values for each eligible `x`. -/
def negativeJitterPairs (n gap : ℕ) : ℕ :=
  (range (n - gap)).sum (fun x => (Ico (x + gap) n).card)

def jitterPairSpace (n : ℕ) : Finset (Σ _ : ℕ, ℕ) :=
  (range n).sigma (fun _ => range n)

def negativeJitterEvent (n gap : ℕ) : Finset (Σ _ : ℕ, ℕ) :=
  (range (n - gap)).sigma (fun x => Ico (x + gap) n)

theorem jitter_pair_space_card (n : ℕ) :
    (jitterPairSpace n).card = n * n := by
  simp [jitterPairSpace]

theorem negative_jitter_event_card (n gap : ℕ) :
    (negativeJitterEvent n gap).card = negativeJitterPairs n gap := by
  simp [negativeJitterEvent, negativeJitterPairs]

theorem negative_jitter_pairs_twice (n gap : ℕ) :
    2 * negativeJitterPairs n gap = (n - gap) * (n - gap + 1) := by
  have hcard : ∀ x ∈ range (n - gap),
      (Ico (x + gap) n).card = (n - gap) - x := by
    intro x hx
    rw [Nat.card_Ico]
    omega
  simp only [negativeJitterPairs]
  rw [sum_congr rfl hcard]
  exact descending_sum_twice (n - gap)

theorem negative_jitter_2497_pairs :
    negativeJitterPairs 8001 2497 = 15149760 := by
  have h := negative_jitter_pairs_twice 8001 2497
  norm_num at h ⊢
  omega

theorem negative_jitter_2503_pairs :
    negativeJitterPairs 8001 2503 = 15116751 := by
  have h := negative_jitter_pairs_twice 8001 2503
  norm_num at h ⊢
  omega

theorem negative_jitter_2497_probability :
    ((negativeJitterEvent 8001 2497).card : ℚ) /
      (jitterPairSpace 8001).card = 15149760 / 64016001 := by
  rw [negative_jitter_event_card, jitter_pair_space_card,
    negative_jitter_2497_pairs]
  norm_num

theorem negative_jitter_2503_probability :
    ((negativeJitterEvent 8001 2503).card : ℚ) /
      (jitterPairSpace 8001).card = 15116751 / 64016001 := by
  rw [negative_jitter_event_card, jitter_pair_space_card,
    negative_jitter_2503_pairs]
  norm_num

/-- Each measurement takes one independent draw in `0..18`; zero produces
the positive outlier. The paired difference is candidate minus control. -/
def outlierPairSpace : Finset (ℕ × ℕ) :=
  (range 19).product (range 19)

def neutralOutlierPairs : Finset (ℕ × ℕ) :=
  outlierPairSpace.filter (fun pair => (pair.1 = 0) ↔ (pair.2 = 0))

def negativeOutlierPairs : Finset (ℕ × ℕ) :=
  outlierPairSpace.filter (fun pair => pair.1 ≠ 0 ∧ pair.2 = 0)

def positiveOutlierPairs : Finset (ℕ × ℕ) :=
  outlierPairSpace.filter (fun pair => pair.1 = 0 ∧ pair.2 ≠ 0)

theorem outlier_pair_space_card : outlierPairSpace.card = 361 := by
  decide +kernel

theorem neutral_outlier_pairs_card : neutralOutlierPairs.card = 325 := by
  decide +kernel

theorem negative_outlier_pairs_card : negativeOutlierPairs.card = 18 := by
  decide +kernel

theorem positive_outlier_pairs_card : positiveOutlierPairs.card = 18 := by
  decide +kernel

def pairedNoise (candidateJitter controlJitter
    candidateOutlier controlOutlier : ℤ) : ℤ :=
  candidateJitter - controlJitter + candidateOutlier - controlOutlier - 3

def outlierValue (draw : ℕ) : ℤ :=
  if draw = 0 then 40000 else 0

theorem lower_tail_branch_characterization (u v a b : ℕ)
    (hu : u < 8001) (hv : v < 8001) :
    pairedNoise ((u : ℤ) - 4000) ((v : ℤ) - 4000)
      (outlierValue a) (outlierValue b) ≤ -2500 ↔
      (a ≠ 0 ∧ b = 0) ∨
        ((a = 0 ↔ b = 0) ∧ u + 2497 ≤ v) := by
  by_cases ha : a = 0 <;> by_cases hb : b = 0 <;>
    simp [outlierValue, ha, hb, pairedNoise] <;> omega

theorem upper_tail_branch_characterization (u v a b : ℕ)
    (hu : u < 8001) (hv : v < 8001) :
    2500 ≤ pairedNoise ((u : ℤ) - 4000) ((v : ℤ) - 4000)
      (outlierValue a) (outlierValue b) ↔
      (a = 0 ∧ b ≠ 0) ∨
        ((a = 0 ↔ b = 0) ∧ v + 2503 ≤ u) := by
  by_cases ha : a = 0 <;> by_cases hb : b = 0 <;>
    simp [outlierValue, ha, hb, pairedNoise] <;> omega

theorem neutral_lower_iff (candidate control outlier : ℤ) :
    pairedNoise candidate control outlier outlier ≤ -2500 ↔
      candidate - control ≤ -2497 := by
  unfold pairedNoise
  omega

theorem neutral_upper_iff (candidate control outlier : ℤ) :
    2500 ≤ pairedNoise candidate control outlier outlier ↔
      2503 ≤ candidate - control := by
  unfold pairedNoise
  omega

theorem negative_outlier_forces_lower (candidate control : ℤ)
    (hc : -4000 ≤ candidate ∧ candidate ≤ 4000)
    (hr : -4000 ≤ control ∧ control ≤ 4000) :
    pairedNoise candidate control 0 40000 ≤ -2500 := by
  unfold pairedNoise
  omega

theorem negative_outlier_excludes_upper (candidate control : ℤ)
    (hc : -4000 ≤ candidate ∧ candidate ≤ 4000)
    (hr : -4000 ≤ control ∧ control ≤ 4000) :
    ¬ 2500 ≤ pairedNoise candidate control 0 40000 := by
  unfold pairedNoise
  omega

theorem positive_outlier_forces_upper (candidate control : ℤ)
    (hc : -4000 ≤ candidate ∧ candidate ≤ 4000)
    (hr : -4000 ≤ control ∧ control ≤ 4000) :
    2500 ≤ pairedNoise candidate control 40000 0 := by
  unfold pairedNoise
  omega

theorem positive_outlier_excludes_lower (candidate control : ℤ)
    (hc : -4000 ≤ candidate ∧ candidate ≤ 4000)
    (hr : -4000 ≤ control ∧ control ≤ 4000) :
    ¬ pairedNoise candidate control 40000 0 ≤ -2500 := by
  unfold pairedNoise
  omega

end Cryptopals.NoisyTimingBudget
