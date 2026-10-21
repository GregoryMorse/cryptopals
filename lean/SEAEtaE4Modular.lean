import SEAEtaJUnit
import Mathlib.NumberTheory.ModularForms.EisensteinSeries.QExpansion

/-! Identify the source's divisor-loop E4 coefficients with Mathlib's
normalized weight-four Eisenstein q-expansion. -/

namespace Cryptopals.SEAEtaE4Modular

open Cryptopals.SEAEtaJUnit
open Cryptopals.SEAEtaFormalLaurent
open scoped ArithmeticFunction.sigma
open ModularForm
open UpperHalfPlane hiding I

theorem source_e4_eq_sigma (n : Nat) :
    e4Coefficient (R := ℂ) n =
      if n = 0 then 1 else (240 : ℂ) * (ArithmeticFunction.sigma 3 n : ℂ) := by
  by_cases zero : n = 0
  · simp [e4Coefficient, zero]
  have divisorSet : n.divisors =
      (Finset.range (n+1)).filter (fun d => 0 < d ∧ d ∣ n) := by
    ext d
    simp only [Nat.divisors, Finset.mem_filter, Finset.mem_Ico,
      Finset.mem_range]
    omega
  rw [e4Coefficient, ite_eq_right zero, ite_eq_right zero,
    ArithmeticFunction.sigma_apply, divisorSet, Finset.sum_filter]
  push_cast
  rw [Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro d _
  split_ifs <;> simp

theorem source_e4_eq_modular_q_coefficient (n : Nat) :
    e4Coefficient (R := ℂ) n =
      (qExpansion 1 (ModularForm.E (by norm_num : 3 ≤ 4))).coeff n := by
  rw [source_e4_eq_sigma,
    EisensteinSeries.E_qExpansion_coeff (k := 4) (by norm_num) (by decide) n]
  by_cases zero : n = 0
  · simp [zero]
  simp [zero, show bernoulli 4 = -1 / 30 by decide +kernel]
  norm_num

theorem source_e4_eq_modular_q_series :
    formalPower (e4Coefficient (R := ℂ)) =
      qExpansion 1 (ModularForm.E (by norm_num : 3 ≤ 4)) := by
  ext n
  simpa [formalPower] using source_e4_eq_modular_q_coefficient n

theorem source_e4_series_value (z : ℍ) :
    (∑' n : Nat, e4Coefficient (R := ℂ) n *
      Function.Periodic.qParam 1 (z : ℂ) ^ n) =
    (ModularForm.E (by norm_num : 3 ≤ 4)) z := by
  have expansion := ModularForm.hasSum_qExpansion
    (f := ModularForm.E (by norm_num : 3 ≤ 4))
    (by norm_num : (0 : ℝ) < 1) one_mem_strictPeriods_SL z
  rw [← expansion.tsum_eq]
  apply tsum_congr
  intro n
  rw [source_e4_eq_modular_q_coefficient]

end Cryptopals.SEAEtaE4Modular
