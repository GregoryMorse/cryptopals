import SEAEtaAnalyticPowerSum

/-! Identify the finite source row with the coefficients of the two local
analytic streams after removing their common ordinary pole. This is a
coefficient bridge, not yet global modular descent or a precision bound. -/
namespace Cryptopals.SEAEtaAnalyticFiniteRow

open Cryptopals.SEAEtaPhase Cryptopals.SEAEtaPowerStreams
open Cryptopals.SEAEtaHostRow Cryptopals.SEAEtaFormalUnit
open Cryptopals.SEAEtaConjugates Cryptopals.SEAEtaExceptionalScale

/-- Coefficient of the complete local power sum after multiplying by its
ordinary pole `q^(i*v/ell)`. The exceptional term starts at the separate
positive exponent `i*v+i*v/ell`. -/
noncomputable def completeCoefficient (ell i n : ℕ) : ℂ :=
  let s := Cryptopals.SEAEtaParameters.sourceS ell
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  let weight := i*v
  let pole := weight/ell
  (ell : ℂ) * PowerSeries.coeff (sourceIndex ell v i n)
    (((formalQuotient (R := ℂ) ell)^(2*s))^i) +
    if weight + pole ≤ n then
      (ell : ℂ)^(s*i) *
        powerStream (inverseUnitCoefficient (exactUnit (F := ℂ) ell s)) i
          (n - (weight + pole))
    else 0

/-- The finite source extraction at every retained index is exactly the
corresponding coefficient of the complete local analytic q-series. In
particular the exceptional guard uses a natural, nonnegative index. -/
theorem finite_row_eq_complete_coefficient (zeta : ℂˣ)
    (ell i n precision : ℕ)
    (primitive : IsPrimitiveRoot zeta ell)
    (positiveEll : 0 < ell) (positivePrecision : 0 < precision)
    (inside : n < precision) :
    let s := Cryptopals.SEAEtaParameters.sourceS ell
    let v := Cryptopals.SEAEtaParameters.sourceV ell
    let exponent : ℤ := (n : ℤ) - ((i*v/ell : ℕ) : ℤ)
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i*v) r
        (finitePowerStream
          (sourceUnitCell (R := ℂ) (ell*precision) ell s)
          (ell*precision) i)).coeff ((ell : ℤ)*exponent) +
      (exceptionalConjugate (i*v) (sourceScale (F := ℂ) ell s i)
        (finitePowerStream
          (sourceReciprocal (F := ℂ) ell s precision)
          precision i)).coeff exponent =
      completeCoefficient ell i n := by
  let s := Cryptopals.SEAEtaParameters.sourceS ell
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  let weight := i*v
  let pole := weight/ell
  have source := source_host_row_with_scale (F := ℂ) zeta ell s v i n
    precision primitive positiveEll positivePrecision inside
  change (∑ r ∈ Finset.range ell,
      twistedConjugate zeta weight r
        (finitePowerStream
          (sourceUnitCell (R := ℂ) (ell*precision) ell s)
          (ell*precision) i)).coeff
          ((ell : ℤ)*((n : ℤ) - (pole : ℤ))) +
      (exceptionalConjugate weight (sourceScale (F := ℂ) ell s i)
        (finitePowerStream
          (sourceReciprocal (F := ℂ) ell s precision)
          precision i)).coeff ((n : ℤ) - (pole : ℤ)) =
      completeCoefficient ell i n
  rw [source]
  change (ell : ℂ) * PowerSeries.coeff (sourceIndex ell v i n)
      (((formalQuotient (R := ℂ) ell)^(2*s))^i) +
      (if (weight : ℤ) ≤ (n : ℤ) - (pole : ℤ) then
        (ell : ℂ)^(s*i) *
          PowerSeries.coeff
            (((n : ℤ) - (pole : ℤ)) - (weight : ℤ)).toNat
            ((Cryptopals.SEAEtaFormalLaurent.formalPower
              (inverseUnitCoefficient (exactUnit (F := ℂ) ell s)))^i)
        else 0) = completeCoefficient ell i n
  have guard : ((weight : ℤ) ≤ (n : ℤ) - (pole : ℤ)) ↔
      weight + pole ≤ n := by omega
  simp only [guard]
  unfold completeCoefficient
  dsimp only
  by_cases h : weight + pole ≤ n
  · rw [ite_eq_left h, ite_eq_left h]
    have index : (((n : ℤ) - (pole : ℤ)) - (weight : ℤ)).toNat =
        n - (weight + pole) := by omega
    rw [index, power_stream_coefficient]
  · rw [ite_eq_right h, ite_eq_right h]

/-- A positive coefficient shift has the expected analytic value whenever
the original q-series is summable. -/
private theorem shifted_series_value (a : ℕ → ℂ) (x : ℂ) (k : ℕ)
    (ha : Summable fun n => a n * x^n) :
    Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
      (fun n => if k ≤ n then a (n-k) else 0) x =
      x^k * Cryptopals.SEAEtaAnalyticEvaluation.seriesValue a x := by
  let f : ℕ → ℂ := fun n => (if k ≤ n then a (n-k) else 0) * x^n
  have tail : Summable (fun n => f (n+k)) := by
    convert ha.mul_left (x^k) using 1
    funext n
    simp [f, pow_add, mul_comm, mul_left_comm]
  have hf : Summable f := (summable_nat_add_iff (f := f) k).mp tail
  have prefixZero : (∑ n ∈ Finset.range k, f n) = 0 := by
    apply Finset.sum_eq_zero
    intro n hn
    simp [f, Nat.not_le_of_lt (Finset.mem_range.mp hn)]
  have split := hf.sum_add_tsum_nat_add k
  rw [prefixZero, zero_add] at split
  calc
    Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
        (fun n => if k ≤ n then a (n-k) else 0) x = ∑' n, f n := rfl
    _ = ∑' n, f (n+k) := split.symm
    _ = x^k * Cryptopals.SEAEtaAnalyticEvaluation.seriesValue a x := by
      unfold Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
      rw [← tsum_mul_left]
      apply tsum_congr
      intro n
      simp [f, pow_add, mul_comm, mul_left_comm]

/-- A finite positive shift preserves convergence of a coefficient series. -/
private theorem shifted_series_summable (a : ℕ → ℂ) (x : ℂ) (k : ℕ)
    (ha : Summable fun n => a n * x^n) :
    Summable fun n => (if k ≤ n then a (n-k) else 0) * x^n := by
  have tail : Summable (fun n =>
      (if k ≤ n+k then a (n+k-k) else 0) * x^(n+k)) := by
    convert ha.mul_left (x^k) using 1
    funext n
    simp [pow_add, mul_comm, mul_left_comm]
  exact (summable_nat_add_iff (f := fun n =>
    (if k ≤ n then a (n-k) else 0) * x^n) k).mp tail

/-- The complete source row is the ordinary selected series plus the
exceptional reciprocal series shifted by its exact natural exponent. This
identity uses the full streams, so finite precision is not assumed. -/
theorem complete_coefficient_series_value (ell i : ℕ) (x : ℂ)
    (ordinarySummable : Summable fun n =>
      ((ell : ℂ) * PowerSeries.coeff
        (sourceIndex ell (Cryptopals.SEAEtaParameters.sourceV ell) i n)
        (((formalQuotient (R := ℂ) ell) ^
          (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)) * x^n)
    (reciprocalSummable : Summable fun n =>
      powerStream
        (inverseUnitCoefficient (exactUnit (F := ℂ) ell
          (Cryptopals.SEAEtaParameters.sourceS ell))) i n * x^n) :
    Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
      (completeCoefficient ell i) x =
      Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
        (fun n => (ell : ℂ) * PowerSeries.coeff
          (sourceIndex ell (Cryptopals.SEAEtaParameters.sourceV ell) i n)
          (((formalQuotient (R := ℂ) ell) ^
            (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)) x +
      x^(i * Cryptopals.SEAEtaParameters.sourceV ell +
          i * Cryptopals.SEAEtaParameters.sourceV ell / ell) *
        Cryptopals.SEAEtaExceptionalScale.sourceScale (F := ℂ) ell
          (Cryptopals.SEAEtaParameters.sourceS ell) i *
        Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
          (powerStream
            (inverseUnitCoefficient (exactUnit (F := ℂ) ell
              (Cryptopals.SEAEtaParameters.sourceS ell))) i) x := by
  let s := Cryptopals.SEAEtaParameters.sourceS ell
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  let shift := i*v + i*v/ell
  let scale := Cryptopals.SEAEtaExceptionalScale.sourceScale (F := ℂ) ell s i
  let ordinary : ℕ → ℂ := fun n =>
    (ell : ℂ) * PowerSeries.coeff (sourceIndex ell v i n)
      (((formalQuotient (R := ℂ) ell)^(2*s))^i)
  let reciprocal : ℕ → ℂ := fun n =>
    powerStream (inverseUnitCoefficient (exactUnit (F := ℂ) ell s)) i n
  have scaledSummable : Summable fun n => (scale * reciprocal n) * x^n := by
    convert reciprocalSummable.mul_left scale using 1
    funext n
    ring
  have shiftedSummable := shifted_series_summable
    (fun n => scale * reciprocal n) x shift scaledSummable
  have sumSplit :
      Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
        (completeCoefficient ell i) x =
      Cryptopals.SEAEtaAnalyticEvaluation.seriesValue ordinary x +
      Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
        (fun n => if shift ≤ n then scale * reciprocal (n-shift) else 0) x := by
    unfold Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
    simp only [completeCoefficient]
    rw [← source_scale_value (F := ℂ) ell s i]
    change (∑' n, (ordinary n +
      (if shift ≤ n then scale * reciprocal (n-shift) else 0)) * x^n) = _
    simp_rw [add_mul]
    exact Summable.tsum_add ordinarySummable shiftedSummable
  rw [sumSplit, shifted_series_value _ x shift scaledSummable]
  have scaleValue :
      Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
        (fun n => scale * reciprocal n) x =
      scale * Cryptopals.SEAEtaAnalyticEvaluation.seriesValue reciprocal x := by
    unfold Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
    rw [← tsum_mul_left]
    simp only [mul_assoc]
  rw [scaleValue]
  dsimp [ordinary, reciprocal, scale, shift, s, v]
  ring

/-- The source's every-`ell`-th coefficient selection remains absolutely
summable in `q=t^ell`. This supplies the convergence missing from the
finite-row-to-analytic bridge; the nonzero residue phase is cancelled
explicitly. -/
theorem ordinary_source_abs_summable_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (nearCusp :
      2 * ‖Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)‖ < 1) :
    Summable fun n =>
      ‖((ell : ℂ) * PowerSeries.coeff
        (sourceIndex ell (Cryptopals.SEAEtaParameters.sourceV ell) i n)
        (((formalQuotient (R := ℂ) ell) ^
          (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)) *
        (Cryptopals.SEAEtaAnalyticExpansion.q z)^n‖ := by
  let t := Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)
  let x := Cryptopals.SEAEtaAnalyticExpansion.q z
  let s := Cryptopals.SEAEtaParameters.sourceS ell
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  let residue := (i*v) % ell
  let coefficients : ℕ → ℂ := fun n => PowerSeries.coeff n
    (((formalQuotient (R := ℂ) ell)^(2*s))^i)
  have full : Summable fun n => ‖coefficients n * t^n‖ := by
    simpa only [coefficients, ← pow_mul] using
      (Cryptopals.SEAEtaAnalyticFilter.source_power_abs_summable_local
        ell (2*s*i) positive t nearCusp)
  have injective : Function.Injective (sourceIndex ell v i) := by
    intro a b same
    dsimp [sourceIndex] at same
    exact mul_left_cancel₀ (Nat.ne_of_gt positive) (Nat.add_right_cancel same)
  have selected := full.comp_injective injective
  have qPower : t^ell = x :=
    Cryptopals.SEAEtaAnalyticConjugates.local_q_power z ell positive
  have term (n : ℕ) :
      ‖coefficients (sourceIndex ell v i n) *
        t^(sourceIndex ell v i n)‖ =
      ‖t^residue‖ * ‖coefficients (sourceIndex ell v i n) * x^n‖ := by
    rw [show sourceIndex ell v i n = ell*n + residue by rfl,
      pow_add, pow_mul, qPower]
    simp only [norm_mul]
    ring
  have scaled : Summable fun n =>
      ‖t^residue‖ * ‖coefficients (sourceIndex ell v i n) * x^n‖ := by
    convert selected using 1
    funext n
    exact (term n).symm
  have phaseNonzero : ‖t^residue‖ ≠ 0 := by
    simp [t, Cryptopals.SEAEtaAnalyticPowerSum.q_nonzero]
  have unscaled : Summable fun n =>
      ‖coefficients (sourceIndex ell v i n) * x^n‖ := by
    convert scaled.mul_left (‖t^residue‖⁻¹) using 1
    funext n
    rw [← mul_assoc, inv_mul_cancel₀ phaseNonzero, one_mul]
  have multiplied := unscaled.mul_left ‖(ell : ℂ)‖
  convert multiplied using 1
  funext n
  simp only [norm_mul]
  ring

/-- On the explicit cusp disk, the complete coefficient stream represented
by every finite host row evaluates to the genuine ordinary-plus-Fricke
analytic power sum after the source's ordinary pole is removed. Both
streams' convergence follows from the proved Euler-product estimates. -/
theorem complete_coefficient_analytic_value_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp :
      2 * ‖Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)‖ < 1) :
    Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
      (completeCoefficient ell i) (Cryptopals.SEAEtaAnalyticExpansion.q z) =
      (Cryptopals.SEAEtaAnalyticExpansion.q z)^(
        i * Cryptopals.SEAEtaParameters.sourceV ell / ell) *
        (Cryptopals.SEAEtaAnalyticPowerSum.ordinarySum z ell i +
          Cryptopals.SEAEtaAnalyticPowerSum.exceptionalValue z ell i) := by
  let x := Cryptopals.SEAEtaAnalyticExpansion.q z
  let s := Cryptopals.SEAEtaParameters.sourceS ell
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  let weight := i*v
  let pole := weight/ell
  have small : 2 * ‖x‖ < 1 :=
    Cryptopals.SEAEtaAnalyticPowerSum.cusp_bound_descends
      z ell positive nearCusp
  have reciprocalSummable : Summable fun n =>
      ‖powerStream
        (inverseUnitCoefficient (exactUnit (F := ℂ) ell s)) i n * x^n‖ :=
    Cryptopals.SEAEtaAnalyticEvaluation.power_stream_abs_summable _ x
      (Cryptopals.SEAEtaAnalyticExceptional.manual_reciprocal_abs_summable_local
        ell s positive x small) i
  have seriesIdentity := complete_coefficient_series_value ell i x
    (ordinary_source_abs_summable_local z ell i positive nearCusp).of_norm
    reciprocalSummable.of_norm
  have hostIdentity :
      Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
        (completeCoefficient ell i) x =
      Cryptopals.SEAEtaAnalyticPowerSum.hostOrdinarySeries z ell i +
        x^(weight+pole) *
          Cryptopals.SEAEtaAnalyticPowerSum.hostExceptionalSeries z ell i := by
    simpa only [Cryptopals.SEAEtaAnalyticPowerSum.hostOrdinarySeries,
      Cryptopals.SEAEtaAnalyticPowerSum.hostExceptionalSeries, mul_assoc]
      using seriesIdentity
  have analyticIdentity :=
    Cryptopals.SEAEtaAnalyticPowerSum.complete_analytic_power_sum_host_local
      z ell i positive upper nearCusp
  change Cryptopals.SEAEtaAnalyticPowerSum.ordinarySum z ell i +
      Cryptopals.SEAEtaAnalyticPowerSum.exceptionalValue z ell i =
      Cryptopals.SEAEtaAnalyticPowerSum.hostOrdinarySeries z ell i / x^pole +
      Cryptopals.SEAEtaAnalyticPowerSum.hostExceptionalSeries z ell i *
        x^weight at analyticIdentity
  change Cryptopals.SEAEtaAnalyticEvaluation.seriesValue
      (completeCoefficient ell i) x =
      x^pole * (Cryptopals.SEAEtaAnalyticPowerSum.ordinarySum z ell i +
        Cryptopals.SEAEtaAnalyticPowerSum.exceptionalValue z ell i)
  rw [hostIdentity, analyticIdentity, pow_add]
  have nonzero : x^pole ≠ 0 := pow_ne_zero _
    (Cryptopals.SEAEtaAnalyticPowerSum.q_nonzero z)
  field_simp

end Cryptopals.SEAEtaAnalyticFiniteRow
