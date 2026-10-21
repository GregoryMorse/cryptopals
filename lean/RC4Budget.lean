import Mathlib.Basic.Real.Basic
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring
import Mathlib.Tactic.FieldSimp

/-! Exact arithmetic for an illustrative conditional two-tail RC4 budget.
    No theorem here asserts an actual lower bound on an RC4 probability gap. -/
namespace Cryptopals.RC4Budget

/-- Abstract arithmetic behind the half-expected-gap margin. -/
theorem half_gap_margin_real (q a r m : ℝ)
    (q_pos : 0 < q) (a_pos : 0 < a) (r_nonneg : 0 ≤ r)
    (budget : r * a ^ 2 + 2 * q * a ≤ q ^ 2)
    (floor_upper : q < (m + 1) * a) :
    r ≤ m ^ 2 := by
  have ha_le_q : a ≤ q := by
    by_contra h
    have hlt : q < a := lt_of_not_ge h
    have hprod : q * q < q * a := mul_lt_mul_of_pos_left hlt q_pos
    nlinarith [mul_pos q_pos a_pos]
  have hfirst : r * a ^ 2 ≤ (q - a) ^ 2 := by nlinarith [budget]
  have hnonneg : 0 ≤ q - a := by linarith
  have hle : q - a ≤ m * a := by linarith
  have hmnonneg : 0 ≤ m * a := hnonneg.trans hle
  have hsecond : (q - a) ^ 2 ≤ (m * a) ^ 2 :=
    (sq_le_sq₀ hnonneg hmnonneg).2 hle
  have hmul : r * a ^ 2 ≤ m ^ 2 * a ^ 2 := by
    nlinarith [hfirst, hsecond]
  exact (mul_le_mul_iff_of_pos_right (pow_pos a_pos 2)).mp hmul

/-- The exact integer formula used by Python and C# is sufficient for both
    Hoeffding exponents. This proves the floor-rounding step for every valid
    rational gap, rather than only the illustrative 30-byte instance. -/
theorem exact_total_budget (n g d exponent : ℕ)
    (n_pos : 0 < n) (g_pos : 0 < g) (d_pos : 0 < d)
    (budget : 8 * exponent * d ^ 2 + 4 * g * d ≤ n * g ^ 2) :
    let margin := n * g / (2 * d)
    2 * margin * d ≤ n * g ∧
      2 * n * exponent ≤ margin ^ 2 := by
  intro margin
  have hdivisor : 0 < 2 * d := by omega
  have hfloor : margin * (2 * d) ≤ n * g := by
    dsimp [margin]
    simpa only [mul_comm] using Nat.div_mul_le_self (n * g) (2 * d)
  have hupper : n * g < (margin + 1) * (2 * d) := by
    dsimp [margin]
    exact (Nat.div_lt_iff_lt_mul hdivisor).mp (Nat.lt_succ_self _)
  have hscaled :
      (2 * n * exponent) * (2 * d) ^ 2 + 2 * (n * g) * (2 * d) ≤
        (n * g) ^ 2 := by
    calc
      (2 * n * exponent) * (2 * d) ^ 2 + 2 * (n * g) * (2 * d)
          = n * (8 * exponent * d ^ 2 + 4 * g * d) := by ring
      _ ≤ n * (n * g ^ 2) := Nat.mul_le_mul_left n budget
      _ = (n * g) ^ 2 := by ring
  have hreal : (2 * n * exponent : ℝ) ≤ (margin : ℝ) ^ 2 := by
    apply half_gap_margin_real (n * g) (2 * d) (2 * n * exponent) margin
      (by positivity) (by positivity) (by positivity)
    · exact_mod_cast hscaled
    · exact_mod_cast hupper
  constructor
  · nlinarith [hfloor]
  · exact_mod_cast hreal

/-- The quotient formula used by both executables rounds a positive ratio up
    without floating point. -/
theorem ceiling_quotient_sufficient (amount divisor : ℕ)
    (amount_pos : 0 < amount) (divisor_pos : 0 < divisor) :
    amount ≤ ((amount - 1) / divisor + 1) * divisor := by
  have hdecomp := Nat.mod_add_div (amount - 1) divisor
  have hmod := Nat.mod_lt (amount - 1) divisor_pos
  have hrearrange : ((amount - 1) / divisor + 1) * divisor =
      divisor * ((amount - 1) / divisor) + divisor := by ring
  rw [hrearrange]
  omega

def sampleBudget (g d exponent : ℕ) : ℕ :=
  let sufficient := 8 * exponent * d ^ 2 + 4 * g * d
  (sufficient - 1) / g ^ 2 + 1

/-- The exact executable ceiling produces enough samples for the half-gap
    margin theorem for every positive numerator and denominator. -/
theorem sampleBudget_margins (g d exponent : ℕ)
    (g_pos : 0 < g) (d_pos : 0 < d) :
    let n := sampleBudget g d exponent
    let margin := n * g / (2 * d)
    2 * margin * d ≤ n * g ∧
      2 * n * exponent ≤ margin ^ 2 := by
  intro n margin
  have hsufficient : 0 < 8 * exponent * d ^ 2 + 4 * g * d := by
    positivity
  have hbudget :
      8 * exponent * d ^ 2 + 4 * g * d ≤ n * g ^ 2 := by
    exact ceiling_quotient_sufficient _ _ hsufficient (pow_pos g_pos 2)
  have n_pos : 0 < n := by
    simpa only [n, sampleBudget, Nat.succ_eq_add_one] using
      (Nat.succ_pos ((8 * exponent * d ^ 2 + 4 * g * d - 1) / g ^ 2))
  exact exact_total_budget n g d exponent n_pos g_pos d_pos hbudget

/-- Both integer thresholds required by the conditional total-failure
    theorem follow from the executable sample-budget formula. -/
theorem sampleBudget_two_tails (g d exponent : ℕ)
    (g_pos : 0 < g) (d_pos : 0 < d) :
    let n := sampleBudget g d exponent
    let margin := n * g / (2 * d)
    2 * n * exponent ≤ margin ^ 2 ∧
      2 * n * exponent * d ^ 2 ≤ (n * g - margin * d) ^ 2 := by
  intro n margin
  obtain ⟨hhalf, hmargin⟩ := sampleBudget_margins g d exponent g_pos d_pos
  change 2 * margin * d ≤ n * g at hhalf
  change 2 * n * exponent ≤ margin ^ 2 at hmargin
  have hmd : margin * d ≤ n * g := by nlinarith [hhalf]
  have hsub := Nat.sub_add_cancel hmd
  have hdiff : margin * d ≤ n * g - margin * d := by
    nlinarith [hhalf, hsub]
  have hsquare : (margin * d) ^ 2 ≤
      (n * g - margin * d) ^ 2 := Nat.pow_le_pow_left hdiff 2
  constructor
  · exact hmargin
  · calc
      2 * n * exponent * d ^ 2 ≤ margin ^ 2 * d ^ 2 :=
        Nat.mul_le_mul_right _ hmargin
      _ = (margin * d) ^ 2 := by ring
      _ ≤ (n * g - margin * d) ^ 2 := hsquare

/-- The executable integer budget implies exactly the real inequalities
    consumed by the Hoeffding completeness theorem. -/
theorem sampleBudget_real_tails (g d exponent : ℕ)
    (g_pos : 0 < g) (d_pos : 0 < d) :
    let n := sampleBudget g d exponent
    let margin := n * g / (2 * d)
    (0 : ℝ) ≤ n * ((g : ℝ) / d) - margin ∧
      (2 : ℝ) * n * exponent ≤
        (n * ((g : ℝ) / d) - margin) ^ 2 := by
  intro n margin
  obtain ⟨hhalf, hwrong⟩ := sampleBudget_margins g d exponent g_pos d_pos
  obtain ⟨_, hshort⟩ := sampleBudget_two_tails g d exponent g_pos d_pos
  change 2 * margin * d ≤ n * g at hhalf
  change 2 * n * exponent * d ^ 2 ≤
    (n * g - margin * d) ^ 2 at hshort
  have hmd : margin * d ≤ n * g := by nlinarith [hhalf]
  have hsub : ((n * g - margin * d : ℕ) : ℝ) =
      (n : ℝ) * g - margin * d := by
    rw [Nat.cast_sub hmd]
    push_cast
    ring
  have hshortR : (2 : ℝ) * n * exponent * d ^ 2 ≤
      ((n : ℝ) * g - margin * d) ^ 2 := by
    have hcast : (2 : ℝ) * n * exponent * d ^ 2 ≤
        ((n * g - margin * d : ℕ) : ℝ) ^ 2 := by
      exact_mod_cast hshort
    rwa [hsub] at hcast
  have hd : (0 : ℝ) < d := by exact_mod_cast d_pos
  have hquot : (n : ℝ) * ((g : ℝ) / d) - margin =
      ((n : ℝ) * g - margin * d) / d := by
    field_simp
  rw [hquot]
  constructor
  · apply div_nonneg
    · have h : (margin : ℝ) * d ≤ n * g := by exact_mod_cast hmd
      linarith
    · exact le_of_lt hd
  · rw [div_pow]
    apply (le_div_iff₀ (pow_pos hd 2)).2
    nlinarith [hshortR]

def illustrativeSamples : Nat := 626938866939
def illustrativeMargin : Nat :=
  illustrativeSamples * 7 / (2 * 160000)

theorem illustrative_samples_match_formula :
    sampleBudget 7 160000 150 = illustrativeSamples := by
  norm_num [sampleBudget, illustrativeSamples]

/-- Thirty cookie/calibration histograms yield at most 2,088,960 ordered
    comparisons, which fit a 21-bit union-bound allowance. -/
theorem comparison_budget :
    (30 + 2) * 256 * 255 ≤ 2 ^ 21 := by norm_num

/-- With a *hypothetical* gap of 7/160000, the exact integer margin meets
    both 129-bit tail thresholds; their sum is at most 2^-128. -/
theorem illustrative_two_tail_margins :
    2 * illustrativeSamples * (129 + 21) ≤ illustrativeMargin ^ 2 ∧
    2 * illustrativeMargin * 160000 ≤ illustrativeSamples * 7 ∧
    2 * illustrativeSamples * (129 + 21) * 160000 ^ 2 ≤
      (illustrativeSamples * 7 - illustrativeMargin * 160000) ^ 2 := by
  norm_num [illustrativeSamples, illustrativeMargin]

end Cryptopals.RC4Budget
