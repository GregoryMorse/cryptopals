import SEAElkiesOdeStep

set_option autoImplicit false

/-! The source-side manual Weierstrass generator as a series of single-cell
updates. Its array-level recurrence is proved in `SEAElkiesOdeStep`; this
module proves that the completed prefix satisfies every ODE cell. -/
namespace Cryptopals.SEAElkiesOdeManualSeries

open SEAElkiesEvenOde SEAElkiesOdeUniqueness SEAElkiesOdeStep

noncomputable def manualSeries
    {F : Type*} [Field F] (a b : F) : ℕ → PowerSeries F
  | 0 => 1
  | n + 1 =>
      let W := manualSeries a b n
      appendCell W (nextCell W a b (n + 1)) (n + 1)

theorem manual_series_constant
    {F : Type*} [Field F] (a b : F) (n : ℕ) :
    PowerSeries.coeff 0 (manualSeries a b n) = 1 := by
  induction n with
  | zero => simp [manualSeries]
  | succ n ih =>
      rw [manualSeries, append_cell_coeff]
      simpa using ih

theorem manual_series_future_zero
    {F : Type*} [Field F] (a b : F) (n k : ℕ)
    (future : n < k) :
    PowerSeries.coeff k (manualSeries a b n) = 0 := by
  induction n with
  | zero => simp [manualSeries, Nat.ne_of_gt future]
  | succ n ih =>
      rw [manualSeries, append_cell_coeff]
      have different : k ≠ n + 1 := by omega
      simp [different, ih (by omega)]

theorem manual_series_host_step
    {F : Type*} [Field F] (a b : F) (k : ℕ) (positive : 1 ≤ k) :
    let W := manualSeries a b k
    PowerSeries.coeff (k + 1) (manualSeries a b (k + 1)) =
      ((∑ i ∈ Finset.range k,
          (((i + 1 : ℕ) : F) - 1) * PowerSeries.coeff (i + 1) W *
            (((k + 1 - (i + 1) : ℕ) : F) - 1) *
              PowerSeries.coeff (k + 1 - (i + 1)) W) -
        (∑ i ∈ Finset.range (k + 2),
          ∑ j ∈ Finset.range (k + 1 - i + 1),
            PowerSeries.coeff i W * PowerSeries.coeff j W *
              PowerSeries.coeff (k + 1 - i - j) W) -
        a * PowerSeries.coeff (k - 1) W -
        (if k + 1 = 3 then b else 0)) *
        (((2 * (k + 1) + 1 : ℕ) : F)⁻¹) := by
  dsimp only
  let W := manualSeries a b k
  have hzero : PowerSeries.coeff (k + 1) W = 0 :=
    manual_series_future_zero a b k (k + 1) (by omega)
  rw [manualSeries, append_cell_sets_next W _ (k + 1) hzero]
  simpa only [show k + 1 - 1 = k by omega,
    show k + 1 - 2 = k - 1 by omega,
    show k + 1 + 1 = k + 2 by omega] using
    next_cell_is_host_recurrence W a b (k + 1) (by omega) hzero

theorem manual_series_ode_prefix
    {F : Type*} [Field F] (a b : F) (degree : ℕ)
    (denominators : ∀ n, 0 < n → n ≤ degree →
      ((2 * n + 1 : ℕ) : F) ≠ 0) :
    ∀ n ≤ degree,
      odeResidual (manualSeries a b degree) a b n = 0 := by
  have invariant : ∀ k ≤ degree, ∀ n ≤ k,
      odeResidual (manualSeries a b k) a b n = 0 := by
    intro k within
    induction k with
    | zero =>
        intro n hn
        have hz : n = 0 := by omega
        subst n
        simp [manualSeries, odeResidual, evenOdeDerivative]
    | succ k ih =>
        intro n hn
        let W := manualSeries a b k
        let q := nextCell W a b (k + 1)
        let V := appendCell W q (k + 1)
        have hzero : PowerSeries.coeff (k + 1) W = 0 :=
          manual_series_future_zero a b k (k + 1) (by omega)
        have h0W : PowerSeries.coeff 0 W = 1 :=
          manual_series_constant a b k
        have h0V : PowerSeries.coeff 0 V = 1 := by
          rw [append_cell_coeff]
          simp [h0W]
        have hnew : odeResidual V a b (k + 1) = 0 :=
          next_cell_cancels_residual W a b (k + 1)
            (by omega) (denominators (k + 1) (by omega) (by omega))
            h0W hzero
        by_cases last : n = k + 1
        · subst n
          simpa only [manualSeries] using hnew
        · have earlier : n ≤ k := by omega
          have same : ∀ i < n,
              PowerSeries.coeff i V = PowerSeries.coeff i W := by
            intro i hi
            exact append_cell_preserves_prefix W q (k + 1) i (by omega)
          have atCell : PowerSeries.coeff n V = PowerSeries.coeff n W :=
            append_cell_preserves_prefix W q (k + 1) n (by omega)
          have shift := ode_residual_shift V W a b n h0V h0W same
          rw [atCell, sub_self, mul_zero] at shift
          have old := ih (by omega) n earlier
          simpa only [manualSeries] using (sub_eq_zero.mp shift).trans old
  exact invariant degree le_rfl

theorem manual_zmod_matches_actual
    (p d : ℕ) [Fact (Nat.Prime p)] (degree : 0 < d)
    (bound : 2 * d + 1 < p) (a b : ZMod p) :
    ∀ n ≤ d,
      PowerSeries.coeff n (manualSeries a b d) =
        PowerSeries.coeff n
          (SEAElkiesActualWpUnit.actualWpUnit a b (2 * d + 1) (by omega)) := by
  have hden : ∀ n, 0 < n → n ≤ d →
      ((2 * n + 1 : ℕ) : ZMod p) ≠ 0 := by
    intro n positive within hz
    have dvd : p ∣ 2 * n + 1 :=
      (ZMod.natCast_eq_zero_iff (2 * n + 1) p).mp hz
    have le : p ≤ 2 * n + 1 := Nat.le_of_dvd (by omega) dvd
    omega
  apply actual_zmod_ode_prefix_unique p d degree bound a b
    (manualSeries a b d) (manual_series_constant a b d)
  intro n within
  exact sub_eq_zero.mp (manual_series_ode_prefix a b d hden n within)

end Cryptopals.SEAElkiesOdeManualSeries
