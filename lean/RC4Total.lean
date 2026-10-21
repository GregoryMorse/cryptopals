import RC4Budget
import RC4Concentration

/-! The exact executable RC4 budget applied to the conditional probability
    theorem. The distributional gap and operating-system RNG remain premises. -/
namespace Cryptopals.RC4Total

open MeasureTheory ProbabilityTheory
open Cryptopals.RC4Budget Cryptopals.RC4Concentration

theorem budgeted_conditional_total_failure
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (g d : ℕ) (g_pos : 0 < g) (d_pos : 0 < d)
    (sample : Fin 32 → ℕ → Ω → Fin 256)
    (counts : Ω → Fin 32 → Fin 256 → Nat)
    (winner : Ω → Fin 32 → Fin 256) (target : Fin 32 → Fin 256)
    (certified : Ω → Prop)
    (counts_eq : ∀ ω h value, counts ω h value =
      byteCountRange (fun i => sample h i ω) (sampleBudget g d 150) value)
    (margin : ∀ ω, certified ω → ∀ h rival, rival ≠ winner ω h →
      counts ω h rival +
        (sampleBudget g d 150 * g / (2 * d)) ≤
        counts ω h (winner ω h))
    (winner_max : ∀ ω h rival,
      counts ω h rival ≤ counts ω h (winner ω h))
    (certificate_complete : ∀ ω,
      (∀ h rival, rival ≠ winner ω h →
        counts ω h rival +
          (sampleBudget g d 150 * g / (2 * d)) ≤
          counts ω h (winner ω h)) → certified ω)
    (independent : ∀ h, iIndepFun (sample h) μ)
    (measurable : ∀ h, ∀ i < sampleBudget g d 150,
      Measurable (sample h i))
    (probability_gap : ∀ h, ∀ i < sampleBudget g d 150,
      ∀ rival, rival ≠ target h →
        μ.real {ω | sample h i ω = rival} + (g : ℝ) / d ≤
          μ.real {ω | sample h i ω = target h}) :
    μ.real {ω | ¬certified ω ∨
      (certified ω ∧ ∃ h, winner ω h ≠ target h)} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  let n := sampleBudget g d 150
  let threshold := n * g / (2 * d)
  have hmargin := sampleBudget_margins g d 150 g_pos d_pos
  have hreal := sampleBudget_real_tails g d 150 g_pos d_pos
  change 2 * threshold * d ≤ n * g ∧
    2 * n * 150 ≤ threshold ^ 2 at hmargin
  change (0 : ℝ) ≤ n * ((g : ℝ) / d) - threshold ∧
    (2 : ℝ) * n * 150 ≤
      (n * ((g : ℝ) / d) - threshold) ^ 2 at hreal
  have n_pos : 0 < n := by
    dsimp [n, sampleBudget]
    exact Nat.succ_pos _
  exact conditional_total_failure_probability μ sample counts winner target
    certified n threshold ((g : ℝ) / d) counts_eq margin winner_max
    certificate_complete independent measurable probability_gap n_pos
    (by positivity) hreal.1 (by norm_num at hmargin ⊢; exact hmargin.2)
    (by norm_num at hreal ⊢; exact hreal.2)

end Cryptopals.RC4Total
