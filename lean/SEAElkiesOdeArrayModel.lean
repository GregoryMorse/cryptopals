import SEAElkiesOdeManualSeries
import SEAElkiesWpHostBridge

set_option autoImplicit false

/-! Functional-array model of the exact Python/C# manual coefficient loop.
The host languages' mutable-array and modular-inverse semantics remain the
final source-level refinement boundary. -/
namespace Cryptopals.SEAElkiesOdeArrayModel

open SEAElkiesOdeUniqueness SEAElkiesOdeStep
open SEAElkiesOdeManualSeries
open SEAElkiesWpHostBridge

noncomputable def hostNext
    {F : Type*} [Field F] (u : ℕ → F) (a b : F) (n : ℕ) : F :=
  ((∑ i ∈ Finset.range (n - 1),
      (((i + 1 : ℕ) : F) - 1) * u (i + 1) *
        (((n - (i + 1) : ℕ) : F) - 1) * u (n - (i + 1))) -
    (∑ i ∈ Finset.range (n + 1),
      ∑ j ∈ Finset.range (n - i + 1),
        u i * u j * u (n - i - j)) -
    a * u (n - 2) - (if n = 3 then b else 0)) *
    (((2 * n + 1 : ℕ) : F)⁻¹)

noncomputable def hostRows
    {F : Type*} [Field F] (a b : F) : ℕ → ℕ → F
  | 0 => fun k => if k = 0 then 1 else 0
  | m + 1 =>
      let u := hostRows a b m
      Function.update u (m + 2) (hostNext u a b (m + 2))

theorem manual_series_one
    {F : Type*} [Field F] (a b : F) :
    manualSeries a b 1 = 1 := by
  have h : odeResidual (1 : PowerSeries F) a b 1 = 0 := by
    simp [odeResidual, SEAElkiesEvenOde.evenOdeDerivative]
  simp [manualSeries, nextCell, h, appendCell]

theorem host_rows_refine_manual_series
    {F : Type*} [Field F] (a b : F) (m k : ℕ) :
    hostRows a b m k = PowerSeries.coeff k (manualSeries a b (m + 1)) := by
  induction m generalizing k with
  | zero =>
      rw [hostRows, manual_series_one]
      simp [PowerSeries.coeff_one]
  | succ m ih =>
      let u := hostRows a b m
      let W := manualSeries a b (m + 1)
      have hnext : hostNext u a b (m + 2) =
          PowerSeries.coeff (m + 2) (manualSeries a b (m + 2)) := by
        have h := manual_series_host_step a b (m + 1) (by omega)
        dsimp only at h
        dsimp only [hostNext]
        simp_rw [show ∀ i, u i = PowerSeries.coeff i W from
          fun i => ih i]
        simpa only [show m + 1 + 1 = m + 2 by omega,
          show m + 1 - 1 = m by omega,
          show m + 2 - 1 = m + 1 by omega,
          show m + 2 - 2 = m by omega,
          show m + 2 + 1 = m + 3 by omega] using h.symm
      rw [show m + 1 + 1 = m + 2 by omega, hostRows,
        Function.update_apply]
      by_cases here : k = m + 2
      · subst k
        simpa using hnext
      · have old : u k = PowerSeries.coeff k W := ih k
        simp only [here, ite_false]
        by_cases before : k < m + 2
        · have preserve := append_cell_preserves_prefix W
            (nextCell W a b (m + 2)) (m + 2) k before
          have hstep : PowerSeries.coeff k (manualSeries a b (m + 2)) =
              PowerSeries.coeff k
                (appendCell W (nextCell W a b (m + 2)) (m + 2)) := by rfl
          rw [hstep]
          exact old.trans preserve.symm
        · have later : m + 2 < k := by omega
          have hz : PowerSeries.coeff k W = 0 :=
            manual_series_future_zero a b (m + 1) k (by omega)
          have hz2 : PowerSeries.coeff k (manualSeries a b (m + 2)) = 0 :=
            manual_series_future_zero a b (m + 2) k later
          exact old.trans (hz.trans hz2.symm)

theorem accepted_host_rows_match_actual
    (p d : ℕ) [Fact (Nat.Prime p)] (degree : 0 < d)
    (bound : 2 * d + 1 < p) (a b : ZMod p)
    (n : ℕ) (within : n ≤ d) :
    hostRows a b (d - 1) n =
      PowerSeries.coeff n
        (SEAElkiesActualWpUnit.actualWpUnit a b (2 * d + 1) (by omega)) := by
  rw [host_rows_refine_manual_series]
  have hd : d - 1 + 1 = d := by omega
  rw [hd]
  exact manual_zmod_matches_actual p d degree bound a b n within

theorem accepted_host_rows_match_wp_unit
    (p d : ℕ) [Fact (Nat.Prime p)] (degree : 0 < d)
    (bound : 2 * d + 1 < p) (a b : ZMod p)
    (n : ℕ) (within : n ≤ d) :
    hostRows a b (d - 1) n =
      SEAElkiesKernelSeriesExtraction.wpUnit
        (actualSourceCoefficients a b (2 * d + 1) (by omega)) n := by
  rw [accepted_host_rows_match_actual p d degree bound a b n within]
  exact (host_wp_unit_exact a b (2 * d + 1) (by omega) n).symm

end Cryptopals.SEAElkiesOdeArrayModel
