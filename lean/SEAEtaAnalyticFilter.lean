import SEAEtaAnalyticExceptional

/-! Analytic evaluation of the ordinary root-of-unity filter. The formal
coefficient cancellation is already proved in `SEAEtaConjugates`; this
module justifies interchanging its finite conjugate sum with the infinite
coefficient sum under the exact absolute-convergence hypotheses. -/
namespace Cryptopals.SEAEtaAnalyticFilter

open Cryptopals.SEAEtaAnalyticEvaluation
open Cryptopals.SEAEtaConjugates Cryptopals.SEAEtaPhase
open Cryptopals.SEAEtaPowerStreams

noncomputable def twistedTerm (zeta : ℂˣ) (weight r : ℕ)
    (coefficients : ℕ → ℂ) (t : ℂ) (n : ℕ) : ℂ :=
  (((zeta ^ ((n : ℤ) - (weight : ℤ)) : ℂˣ) : ℂ)^r) *
    coefficients n * t^n

/-- A finite sum of analytic ordinary conjugates has exactly the same
root-of-unity cancellation as the formal Laurent coefficient row. -/
theorem finite_twist_sum_filter (zeta : ℂˣ) (ell weight : ℕ)
    (primitive : IsPrimitiveRoot zeta ell)
    (coefficients : ℕ → ℂ) (t : ℂ)
    (summable : ∀ r ∈ Finset.range ell,
      Summable (twistedTerm zeta weight r coefficients t)) :
    (∑ r ∈ Finset.range ell,
      seriesValue (fun n =>
        (((zeta ^ ((n : ℤ) - (weight : ℤ)) : ℂˣ) : ℂ)^r) *
          coefficients n) t) =
      seriesValue (fun n =>
        if (ell : ℤ) ∣ (n : ℤ) - (weight : ℤ)
        then (ell : ℂ) * coefficients n else 0) t := by
  change (∑ r ∈ Finset.range ell, ∑' n : ℕ,
    twistedTerm zeta weight r coefficients t n) =
      ∑' n : ℕ,
        (if (ell : ℤ) ∣ (n : ℤ) - (weight : ℤ)
        then (ell : ℂ) * coefficients n else 0) * t^n
  rw [← Summable.tsum_finsetSum summable]
  apply tsum_congr
  intro n
  change (∑ r ∈ Finset.range ell,
    (((zeta ^ ((n : ℤ) - (weight : ℤ)) : ℂˣ) : ℂ)^r) *
      coefficients n * t^n) = _
  rw [← Finset.sum_mul]
  rw [coefficient_filter zeta ell primitive
    ((n : ℤ) - (weight : ℤ)) (coefficients n)]

/-- The exact formal eta-quotient powers, as produced by the source's
low-first multiplication, are absolutely summable near the cusp. -/
theorem source_power_abs_summable_local (ell k : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    Summable fun n : ℕ =>
      ‖PowerSeries.coeff n
        ((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell)^k) * x^n‖ := by
  have small : ‖x‖ < 1 := by linarith [norm_nonneg x]
  let base : ℕ → ℂ := fun n => PowerSeries.coeff n
    (Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell)
  have etaSummable : Summable fun n : ℕ =>
      ‖Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := ℂ) n * x^n‖ := by
    simpa only [Cryptopals.SEAEtaFormalUnit.etaCoefficients] using
      euler_coeff_abs_summable x small
  have baseSummable : Summable fun n : ℕ => ‖base n * x^n‖ := by
    have convolution := convolution_abs_summable
      (Cryptopals.SEAEtaFormalUnit.etaCoefficients (R := ℂ))
      (Cryptopals.SEAEtaFormalUnit.inverseSubstituted (R := ℂ) ell)
      x etaSummable
      (substituted_inverse_abs_summable_local ell positive x inside)
    convert convolution using 1
    funext n
    exact congrArg (fun value : ℂ => ‖value * x^n‖)
      (formal_quotient_coefficient_convolution ell n)
  have powered := power_stream_abs_summable base x baseSummable k
  convert powered using 1
  funext n
  have formalBase : Cryptopals.SEAEtaFormalLaurent.formalPower base =
      Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell := by
    ext j
    simp [Cryptopals.SEAEtaFormalLaurent.formalPower, base]
  rw [power_stream_coefficient, formalBase]

theorem twisted_term_abs_summable (zeta : ℂˣ)
    (unitNorm : ‖(zeta : ℂ)‖ = 1) (weight r : ℕ)
    (coefficients : ℕ → ℂ) (t : ℂ)
    (summable : Summable fun n : ℕ => ‖coefficients n * t^n‖) :
    Summable fun n : ℕ => ‖twistedTerm zeta weight r coefficients t n‖ := by
  have normPhase (n : ℕ) :
      ‖(((zeta ^ ((n : ℤ) - (weight : ℤ)) : ℂˣ) : ℂ)^r)‖ = 1 := by
    simp only [norm_pow, Units.val_zpow_eq_zpow_val, norm_zpow,
      unitNorm, one_zpow, one_pow]
  simpa only [twistedTerm, mul_assoc, norm_mul, normPhase, one_mul] using summable

/-- The actual ordinary source powers satisfy the convergence premise for
every primitive-root twist, so the finite filter theorem applies without a
free analytic hypothesis. -/
theorem source_ordinary_twists_abs_summable_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (nearCusp : 2 * ‖Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)‖ < 1)
    (r : ℕ) :
    Summable (twistedTerm
      (Cryptopals.SEAEtaAnalyticTwists.rootUnit ell)
      (i * Cryptopals.SEAEtaParameters.sourceV ell) r
      (fun n => PowerSeries.coeff n
        (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
          (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i))
      (Cryptopals.SEAEtaAnalyticExpansion.q (z / ell))) := by
  have unitNorm :
      ‖((Cryptopals.SEAEtaAnalyticTwists.rootUnit ell : ℂˣ) : ℂ)‖ = 1 := by
    rw [Cryptopals.SEAEtaAnalyticTwists.root_unit_val]
    exact Cryptopals.SEAEtaAnalyticTwists.root_norm_one ell
  have powers := source_power_abs_summable_local ell
    (2 * Cryptopals.SEAEtaParameters.sourceS ell * i)
    positive (Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)) nearCusp
  simpa only [pow_mul] using (twisted_term_abs_summable
    (Cryptopals.SEAEtaAnalyticTwists.rootUnit ell) unitNorm
    (i * Cryptopals.SEAEtaParameters.sourceV ell) r
    (fun n => PowerSeries.coeff n
      ((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell * i)))
    (Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)) powers).of_norm

/-- No convergence assumption remains: the complete ordinary eta-source
conjugate sum has the exact coefficient selection used by the host. -/
theorem source_ordinary_filter_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (nearCusp : 2 * ‖Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)‖ < 1) :
    let weight := i * Cryptopals.SEAEtaParameters.sourceV ell
    let coefficients : ℕ → ℂ := fun n => PowerSeries.coeff n
      (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)
    (∑ r ∈ Finset.range ell,
      seriesValue (fun n =>
        (((Cryptopals.SEAEtaAnalyticTwists.rootUnit ell ^
          ((n : ℤ) - (weight : ℤ)) : ℂˣ) : ℂ)^r) *
          coefficients n)
        (Cryptopals.SEAEtaAnalyticExpansion.q (z / ell))) =
      seriesValue (fun n =>
        if (ell : ℤ) ∣ (n : ℤ) - (weight : ℤ)
        then (ell : ℂ) * coefficients n else 0)
        (Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)) := by
  dsimp
  have primitive : IsPrimitiveRoot
      (Cryptopals.SEAEtaAnalyticTwists.rootUnit ell) ell := by
    apply IsPrimitiveRoot.coe_units_iff.mp
    simpa only [Cryptopals.SEAEtaAnalyticTwists.root_unit_val] using
      Cryptopals.SEAEtaAnalyticConjugates.root_primitive ell positive
  exact finite_twist_sum_filter
    (Cryptopals.SEAEtaAnalyticTwists.rootUnit ell) ell
    (i * Cryptopals.SEAEtaParameters.sourceV ell) primitive
    (fun n => PowerSeries.coeff n
      (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i))
    (Cryptopals.SEAEtaAnalyticExpansion.q (z / ell))
    (fun r _ => source_ordinary_twists_abs_summable_local z ell i
      positive nearCusp r)

/-- The *analytic* sum of all ordinary eta conjugates is the source's
filtered coefficient series after the shared Laurent pole shift. This is
the local analytic counterpart of the retained host power-sum row. -/
theorem ordinary_analytic_power_sum_filter_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)‖ < 1) :
    let weight := i * Cryptopals.SEAEtaParameters.sourceV ell
    let t := Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)
    let coefficients : ℕ → ℂ := fun n => PowerSeries.coeff n
      (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)
    (∑ r ∈ Finset.range ell,
      (Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
        ell (Cryptopals.SEAEtaParameters.sourceS ell))^i) * t^weight =
      seriesValue (fun n =>
        if (ell : ℤ) ∣ (n : ℤ) - (weight : ℤ)
        then (ell : ℂ) * coefficients n else 0) t := by
  dsimp
  let t := Cryptopals.SEAEtaAnalyticExpansion.q (z / ell)
  let coefficients : ℕ → ℂ := fun n => PowerSeries.coeff n
    (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
      (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)
  calc
    _ = ∑ r ∈ Finset.range ell,
      (Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
        ell (Cryptopals.SEAEtaParameters.sourceS ell))^i *
          t^(i * Cryptopals.SEAEtaParameters.sourceV ell) := by
      rw [Finset.sum_mul]
    _ = ∑ r ∈ Finset.range ell,
      seriesValue (fun n =>
        (((Cryptopals.SEAEtaAnalyticTwists.rootUnit ell ^
          ((n : ℤ) - ((i * Cryptopals.SEAEtaParameters.sourceV ell : ℕ) : ℤ)) : ℂˣ) : ℂ)^r) *
          coefficients n) t := by
      apply Finset.sum_congr rfl
      intro r _
      have bridge := Cryptopals.SEAEtaAnalyticTwists.formal_ordinary_stream_matches_eta_local
        z ell r i positive upper nearCusp
      dsimp at bridge
      simpa only [Nat.cast_mul, coefficients, t] using bridge.symm
    _ = _ := by
      have filter := source_ordinary_filter_local z ell i positive nearCusp
      dsimp at filter
      simp only [Nat.cast_mul]
      simpa only [coefficients, t] using filter

end Cryptopals.SEAEtaAnalyticFilter
