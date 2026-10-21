import Mathlib.Data.Nat.Choose.Bounds
import Mathlib.Algebra.BigOperators.Intervals
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring

/-! A finite binomial-tail route for the 1,025-observation median. It avoids
loading the full measure-theoretic sub-Gaussian library on the local machine. -/
namespace Cryptopals.NoisyTimingBudget

open Finset

private theorem majority_term_bound (p q : ℚ)
    (hp : 0 ≤ p) (hq : 0 ≤ q) (hpq : p ≤ q)
    (k : ℕ) (hk : 513 ≤ k) (hmax : k ≤ 1025) :
    p ^ k * q ^ (1025 - k) ≤ p ^ 513 * q ^ 512 := by
  let extra := k - 513
  have hek : k = 513 + extra := by dsimp [extra]; omega
  have hemax : extra ≤ 512 := by dsimp [extra]; omega
  have hrest : 1025 - k = 512 - extra := by omega
  rw [hrest, hek, pow_add]
  have hpow : p ^ extra ≤ q ^ extra := pow_le_pow_left₀ hp hpq extra
  have hm : p ^ extra * q ^ (512 - extra) ≤
      q ^ extra * q ^ (512 - extra) :=
    mul_le_mul_of_nonneg_right hpow (pow_nonneg hq _)
  have hr : q ^ extra * q ^ (512 - extra) = q ^ 512 := by
    have sum : extra + (512 - extra) = 512 := by omega
    rw [← pow_add, sum]
  calc
    p ^ 513 * p ^ extra * q ^ (512 - extra) =
        p ^ 513 * (p ^ extra * q ^ (512 - extra)) := by rw [mul_assoc]
    _ ≤ p ^ 513 * (q ^ extra * q ^ (512 - extra)) :=
      mul_le_mul_of_nonneg_left hm (pow_nonneg hp _)
    _ = p ^ 513 * q ^ 512 := by rw [hr]

/-- Binomial law for at least 513 bad observations out of 1,025, using the
conservative bad-observation probability `27/100`. -/
def binomialMajorityTail : ℚ :=
  (range 513).sum fun j =>
    (Nat.choose 1025 (j + 513) : ℚ) *
      (27 / 100 : ℚ) ^ (j + 513) * (73 / 100 : ℚ) ^ (512 - j)

theorem binomial_majority_tail_le_uniform_term :
    binomialMajorityTail ≤
      513 * (2 : ℚ) ^ 1025 * (27 / 100 : ℚ) ^ 513 *
        (73 / 100 : ℚ) ^ 512 := by
  have perTerm : ∀ j ∈ range 513,
      (Nat.choose 1025 (j + 513) : ℚ) *
        (27 / 100 : ℚ) ^ (j + 513) * (73 / 100 : ℚ) ^ (512 - j) ≤
      (2 : ℚ) ^ 1025 * (27 / 100 : ℚ) ^ 513 *
        (73 / 100 : ℚ) ^ 512 := by
    intro j hj
    have bound : j < 513 := mem_range.mp hj
    have hchoose : (Nat.choose 1025 (j + 513) : ℚ) ≤ (2 : ℚ) ^ 1025 := by
      exact_mod_cast Nat.choose_le_two_pow 1025 (j + 513)
    have hweight := majority_term_bound (27 / 100 : ℚ) (73 / 100 : ℚ)
      (by norm_num) (by norm_num) (by norm_num)
      (j + 513) (by omega) (by omega)
    calc
      (Nat.choose 1025 (j + 513) : ℚ) *
          (27 / 100 : ℚ) ^ (j + 513) * (73 / 100 : ℚ) ^ (512 - j) =
        (Nat.choose 1025 (j + 513) : ℚ) *
          ((27 / 100 : ℚ) ^ (j + 513) *
            (73 / 100 : ℚ) ^ (1025 - (j + 513))) := by
              have hexp : 1025 - (j + 513) = 512 - j := by omega
              rw [hexp, mul_assoc]
      _ ≤ (2 : ℚ) ^ 1025 *
          ((27 / 100 : ℚ) ^ 513 * (73 / 100 : ℚ) ^ 512) := by
            exact mul_le_mul hchoose hweight
              (by positivity) (by positivity)
      _ = (2 : ℚ) ^ 1025 * (27 / 100 : ℚ) ^ 513 *
          (73 / 100 : ℚ) ^ 512 := by rw [mul_assoc]
  calc
    binomialMajorityTail ≤ (range 513).sum (fun _ =>
        (2 : ℚ) ^ 1025 * (27 / 100 : ℚ) ^ 513 *
          (73 / 100 : ℚ) ^ 512) := by
            exact sum_le_sum perTerm
    _ = 513 * (2 : ℚ) ^ 1025 * (27 / 100 : ℚ) ^ 513 *
          (73 / 100 : ℚ) ^ 512 := by simp [mul_assoc]

private theorem majority_power_factorization (p q : ℚ) :
    (2 : ℚ) ^ 1025 * p ^ 513 * q ^ 512 =
      2 * p * (4 * p * q) ^ 512 := by
  rw [show 1025 = 2 * 512 + 1 by decide, pow_add, pow_mul,
    show 513 = 512 + 1 by decide, pow_add]
  rw [show (2 : ℚ) ^ 2 = 4 by norm_num]
  rw [pow_one, pow_one]
  rw [mul_pow, mul_pow]
  ring

private theorem majority_uniform_term_lt_2pow_143_of_envelope
    (p q : ℚ) (hp : 0 ≤ p) (hq : 0 ≤ q)
    (hscale : 2 * p ≤ 1) (hbase : 4 * p * q ≤ 4 / 5) :
    513 * (2 : ℚ) ^ 1025 * p ^ 513 * q ^ 512 <
      (1 / 2 : ℚ) ^ 143 := by
  have basePow : (4 * p * q) ^ 512 ≤ (4 / 5 : ℚ) ^ 512 :=
    pow_le_pow_left₀ (by positivity) hbase 512
  have block : (4 / 5 : ℚ) ^ 10 ≤ 1 / 8 := by norm_num
  have blockPow : ((4 / 5 : ℚ) ^ 10) ^ 51 ≤ (1 / 8 : ℚ) ^ 51 :=
    pow_le_pow_left₀ (by positivity) block 51
  have split : (4 / 5 : ℚ) ^ 512 =
      ((4 / 5 : ℚ) ^ 10) ^ 51 * (4 / 5 : ℚ) ^ 2 := by
    rw [← pow_mul, ← pow_add]
  have coarse : (4 / 5 : ℚ) ^ 512 ≤ (1 / 8 : ℚ) ^ 51 := by
    rw [split]
    have small : (4 / 5 : ℚ) ^ 2 ≤ 1 := by norm_num
    have product := mul_le_mul blockPow small (by positivity) (by positivity)
    simpa only [mul_one] using product
  have final : (513 : ℚ) * (1 / 8 : ℚ) ^ 51 <
      (1 / 2 : ℚ) ^ 143 := by norm_num
  calc
    513 * (2 : ℚ) ^ 1025 * p ^ 513 * q ^ 512 =
        (513 * (2 * p)) * (4 * p * q) ^ 512 := by
          rw [show 513 * (2 : ℚ) ^ 1025 * p ^ 513 * q ^ 512 =
              513 * ((2 : ℚ) ^ 1025 * p ^ 513 * q ^ 512) by ring]
          rw [majority_power_factorization]
          ring
    _ ≤ 513 * (1 / 8 : ℚ) ^ 51 := by
      have scale : 513 * (2 * p) ≤ (513 : ℚ) := by
        have := mul_le_mul_of_nonneg_left hscale (show (0 : ℚ) ≤ 513 by norm_num)
        simpa using this
      have hpower : (4 * p * q) ^ 512 ≤ (1 / 8 : ℚ) ^ 51 :=
        basePow.trans coarse
      exact mul_le_mul scale hpower (by positivity) (by positivity)
    _ < (1 / 2 : ℚ) ^ 143 := final

theorem majority_uniform_term_lt_2pow_143 :
    513 * (2 : ℚ) ^ 1025 * (27 / 100 : ℚ) ^ 513 *
      (73 / 100 : ℚ) ^ 512 < (1 / 2 : ℚ) ^ 143 := by
  apply majority_uniform_term_lt_2pow_143_of_envelope
  all_goals norm_num

theorem binomial_majority_tail_lt_2pow_143 :
    binomialMajorityTail < (1 / 2 : ℚ) ^ 143 :=
  lt_of_le_of_lt binomial_majority_tail_le_uniform_term
    majority_uniform_term_lt_2pow_143

theorem binomial_candidate_union_lt_2pow_129 :
    (10240 : ℚ) * binomialMajorityTail < (1 / 2 : ℚ) ^ 129 := by
  calc
    (10240 : ℚ) * binomialMajorityTail <
        10240 * (1 / 2 : ℚ) ^ 143 := by
          exact mul_lt_mul_of_pos_left binomial_majority_tail_lt_2pow_143
            (by norm_num)
    _ < (1 / 2 : ℚ) ^ 129 := by norm_num

/-- The same finite bound applies directly to either exact one-pair tail
probability, without a stochastic-monotonicity assumption. -/
def binomialMajorityTailAt (p : ℚ) : ℚ :=
  (range 513).sum fun j =>
    (Nat.choose 1025 (j + 513) : ℚ) * p ^ (j + 513) *
      (1 - p) ^ (512 - j)

private theorem binomial_majority_tail_le_uniform_term_at
    (p : ℚ) (hp : 0 ≤ p) (hq : 0 ≤ 1 - p)
    (hpq : p ≤ 1 - p) :
    binomialMajorityTailAt p ≤
      513 * (2 : ℚ) ^ 1025 * p ^ 513 * (1 - p) ^ 512 := by
  have perTerm : ∀ j ∈ range 513,
      (Nat.choose 1025 (j + 513) : ℚ) * p ^ (j + 513) *
        (1 - p) ^ (512 - j) ≤
      (2 : ℚ) ^ 1025 * p ^ 513 * (1 - p) ^ 512 := by
    intro j hj
    have bound : j < 513 := mem_range.mp hj
    have hchoose : (Nat.choose 1025 (j + 513) : ℚ) ≤ (2 : ℚ) ^ 1025 := by
      exact_mod_cast Nat.choose_le_two_pow 1025 (j + 513)
    have hweight := majority_term_bound p (1 - p) hp hq hpq
      (j + 513) (by omega) (by omega)
    have hexp : 1025 - (j + 513) = 512 - j := by omega
    calc
      (Nat.choose 1025 (j + 513) : ℚ) * p ^ (j + 513) *
          (1 - p) ^ (512 - j) =
        (Nat.choose 1025 (j + 513) : ℚ) *
          (p ^ (j + 513) * (1 - p) ^ (1025 - (j + 513))) := by
            rw [hexp, mul_assoc]
      _ ≤ (2 : ℚ) ^ 1025 * (p ^ 513 * (1 - p) ^ 512) := by
        have hnonneg : 0 ≤ p ^ (j + 513) *
            (1 - p) ^ (1025 - (j + 513)) :=
          mul_nonneg (pow_nonneg hp _) (pow_nonneg hq _)
        exact mul_le_mul hchoose hweight hnonneg
          (pow_nonneg (show (0 : ℚ) ≤ 2 by norm_num) _)
      _ = (2 : ℚ) ^ 1025 * p ^ 513 * (1 - p) ^ 512 := by
        rw [mul_assoc]
  calc
    binomialMajorityTailAt p ≤ (range 513).sum (fun _ =>
        (2 : ℚ) ^ 1025 * p ^ 513 * (1 - p) ^ 512) := by
          exact sum_le_sum perTerm
    _ = 513 * (2 : ℚ) ^ 1025 * p ^ 513 * (1 - p) ^ 512 := by
      simp [mul_assoc]

def exactLowerOnePairTail : ℚ := 2025320006 / 7703258787
def exactUpperOnePairTail : ℚ := 673914677 / 2567752929

theorem exact_lower_binomial_tail_lt_2pow_143 :
    binomialMajorityTailAt exactLowerOnePairTail <
      (1 / 2 : ℚ) ^ 143 := by
  have hp : 0 ≤ exactLowerOnePairTail := by norm_num [exactLowerOnePairTail]
  have hq : 0 ≤ 1 - exactLowerOnePairTail := by norm_num [exactLowerOnePairTail]
  have hpq : exactLowerOnePairTail ≤ 1 - exactLowerOnePairTail := by
    norm_num [exactLowerOnePairTail]
  have hscale : 2 * exactLowerOnePairTail ≤ 1 := by
    norm_num [exactLowerOnePairTail]
  have hbase : 4 * exactLowerOnePairTail * (1 - exactLowerOnePairTail) ≤
      (4 / 5 : ℚ) := by norm_num [exactLowerOnePairTail]
  exact (binomial_majority_tail_le_uniform_term_at _ hp hq hpq).trans_lt
    (majority_uniform_term_lt_2pow_143_of_envelope _ _ hp hq hscale hbase)

theorem exact_upper_binomial_tail_lt_2pow_143 :
    binomialMajorityTailAt exactUpperOnePairTail <
      (1 / 2 : ℚ) ^ 143 := by
  have hp : 0 ≤ exactUpperOnePairTail := by norm_num [exactUpperOnePairTail]
  have hq : 0 ≤ 1 - exactUpperOnePairTail := by norm_num [exactUpperOnePairTail]
  have hpq : exactUpperOnePairTail ≤ 1 - exactUpperOnePairTail := by
    norm_num [exactUpperOnePairTail]
  have hscale : 2 * exactUpperOnePairTail ≤ 1 := by
    norm_num [exactUpperOnePairTail]
  have hbase : 4 * exactUpperOnePairTail * (1 - exactUpperOnePairTail) ≤
      (4 / 5 : ℚ) := by norm_num [exactUpperOnePairTail]
  exact (binomial_majority_tail_le_uniform_term_at _ hp hq hpq).trans_lt
    (majority_uniform_term_lt_2pow_143_of_envelope _ _ hp hq hscale hbase)

theorem exact_candidate_union_lt_2pow_129 :
    (5120 : ℚ) *
      (binomialMajorityTailAt exactLowerOnePairTail +
        binomialMajorityTailAt exactUpperOnePairTail) <
      (1 / 2 : ℚ) ^ 129 := by
  have lower := exact_lower_binomial_tail_lt_2pow_143
  have upper := exact_upper_binomial_tail_lt_2pow_143
  have combined : binomialMajorityTailAt exactLowerOnePairTail +
      binomialMajorityTailAt exactUpperOnePairTail <
      2 * (1 / 2 : ℚ) ^ 143 := by
        simpa only [two_mul] using add_lt_add lower upper
  calc
    (5120 : ℚ) * (binomialMajorityTailAt exactLowerOnePairTail +
        binomialMajorityTailAt exactUpperOnePairTail) <
      5120 * (2 * (1 / 2 : ℚ) ^ 143) :=
        mul_lt_mul_of_pos_left combined (by norm_num)
    _ < (1 / 2 : ℚ) ^ 129 := by norm_num

theorem exact_binomial_and_sampler_budget_lt_2pow_128 :
    (5120 : ℚ) *
      (binomialMajorityTailAt exactLowerOnePairTail +
        binomialMajorityTailAt exactUpperOnePairTail) +
      26219502 * (1 / 2 : ℚ) ^ 179 <
      (1 / 2 : ℚ) ^ 128 := by
  have sampler : (26219502 : ℚ) * (1 / 2 : ℚ) ^ 179 <
      (1 / 2 : ℚ) ^ 129 := by norm_num
  have combined := add_lt_add exact_candidate_union_lt_2pow_129 sampler
  calc
    _ < (1 / 2 : ℚ) ^ 129 + (1 / 2 : ℚ) ^ 129 := combined
    _ = (1 / 2 : ℚ) ^ 128 := by norm_num

end Cryptopals.NoisyTimingBudget
