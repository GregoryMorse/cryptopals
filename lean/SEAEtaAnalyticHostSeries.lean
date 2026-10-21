import SEAEtaAnalyticFilter

/-! Reindex the analytic root-filtered Laurent stream into the exact
low-first `q` series selected by the source generator. -/
namespace Cryptopals.SEAEtaAnalyticHostSeries

open Cryptopals.SEAEtaAnalyticEvaluation

private def residueEquiv (ell weight : ℕ) (positive : 0 < ell) :
    ℕ ≃ {n : ℕ // n % ell = weight % ell} where
  toFun k := ⟨weight % ell + ell * k, by
    rw [Nat.add_mul_mod_self_left, Nat.mod_mod]⟩
  invFun n := n.1 / ell
  left_inv k := by
    dsimp
    rw [Nat.add_mul_div_left _ _ positive]
    simp [Nat.div_eq_of_lt (Nat.mod_lt weight positive)]
  right_inv n := by
    apply Subtype.ext
    dsimp
    exact (congrArg (fun a : ℕ => a + ell * (n.1 / ell)) n.2.symm).trans
      (Nat.mod_add_div n.1 ell)

private theorem int_divisor_iff_residue (ell weight n : ℕ) :
    (ell : ℤ) ∣ (n : ℤ) - (weight : ℤ) ↔
      n % ell = weight % ell := by
  simpa only [Nat.ModEq, eq_comm] using
    (Nat.modEq_iff_dvd (n := ell) (a := weight) (b := n)).symm

/-- Filtering exponents `n ≡ weight (mod ell)` is exactly a series in
`t^ell`, with the remaining `t^(weight mod ell)` phase factored out. -/
theorem filtered_series_reindex (ell weight : ℕ) (positive : 0 < ell)
    (coefficients : ℕ → ℂ) (t : ℂ) :
    seriesValue (fun n =>
      if (ell : ℤ) ∣ (n : ℤ) - (weight : ℤ)
      then (ell : ℂ) * coefficients n else 0) t =
      t^(weight % ell) *
        seriesValue (fun k => (ell : ℂ) *
          coefficients (ell*k + weight % ell)) (t^ell) := by
  let f : ℕ → ℂ := fun n =>
    (if (ell : ℤ) ∣ (n : ℤ) - (weight : ℤ)
      then (ell : ℂ) * coefficients n else 0) * t^n
  have support : Function.support f ⊆
      {n : ℕ | n % ell = weight % ell} := by
    intro n hn
    by_contra notResidue
    have notDiv : ¬(ell : ℤ) ∣ (n : ℤ) - (weight : ℤ) :=
      fun divisible => notResidue ((int_divisor_iff_residue ell weight n).mp divisible)
    exact hn (by simp [f, notDiv])
  let e := residueEquiv ell weight positive
  calc
    seriesValue (fun n =>
        if (ell : ℤ) ∣ (n : ℤ) - (weight : ℤ)
        then (ell : ℂ) * coefficients n else 0) t =
      ∑' n : ℕ, f n := rfl
    _ = ∑' n : {n : ℕ // n % ell = weight % ell}, f n.1 :=
      (tsum_subtype_eq_of_support_subset support).symm
    _ = ∑' k : ℕ, f (e k).1 :=
      (e.tsum_eq (fun n => f n.1)).symm
    _ = ∑' k : ℕ,
        t^(weight % ell) *
          ((ell : ℂ) * coefficients (ell*k + weight % ell) * (t^ell)^k) := by
      apply tsum_congr
      intro k
      have residue : (weight % ell + ell*k) % ell = weight % ell := by
        rw [Nat.add_mul_mod_self_left, Nat.mod_mod]
      have divisible := (int_divisor_iff_residue ell weight
        (weight % ell + ell*k)).mpr residue
      change (if (ell : ℤ) ∣ ((weight % ell + ell*k : ℕ) : ℤ) - (weight : ℤ)
        then (ell : ℂ) * coefficients (weight % ell + ell*k) else 0) *
          t^(weight % ell + ell*k) = _
      rw [ite_eq_left divisible]
      rw [Nat.add_comm (weight % ell), pow_add, pow_mul]
      ring
    _ = _ := by
      rw [tsum_mul_left]
      rfl

/-- The analytic sum of every ordinary conjugate power is exactly the
complete source-selected host `q` series, up to the explicit residue
factor `t^(i*v mod ell)`. The host stores finite prefixes of this series. -/
theorem ordinary_analytic_power_sum_host_series_local
    (z : ℂ) (ell i : ℕ) (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp :
      2 * ‖Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)‖ < 1) :
    let v := Cryptopals.SEAEtaParameters.sourceV ell
    let s := Cryptopals.SEAEtaParameters.sourceS ell
    let t := Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)
    (∑ r ∈ Finset.range ell,
      (Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
        ell s)^i) * t^(i*v) =
      t^((i*v) % ell) *
        seriesValue (fun n => (ell : ℂ) * PowerSeries.coeff
          (Cryptopals.SEAEtaPhase.sourceIndex ell v i n)
          (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
            (2*s))^i)) (Cryptopals.SEAEtaAnalyticExpansion.q z) := by
  dsimp
  rw [Cryptopals.SEAEtaAnalyticFilter.ordinary_analytic_power_sum_filter_local
    z ell i positive upper nearCusp]
  rw [filtered_series_reindex ell
    (i * Cryptopals.SEAEtaParameters.sourceV ell) positive]
  rw [Cryptopals.SEAEtaAnalyticConjugates.local_q_power z ell positive]
  rfl

end Cryptopals.SEAEtaAnalyticHostSeries
