import SEAEtaWeightedSource59
import Mathlib.FieldTheory.Separable

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Exact leading constants separate all analytic eta conjugates near
the cusp. This supplies genuine generic separability, rather than an
assumed squarefree norm, for algebraic identity transfer. -/
namespace Cryptopals.SEAEtaCuspSeparation59

open SEAEtaAnalyticExpansion SEAEtaAnalyticConjugates SEAEtaParameters
open SEAEtaAnalyticNorm SEAEtaAnalyticEvaluation

theorem euler_continuous_at_zero : ContinuousAt (eulerFunction : ℂ → ℂ) 0 := by
  exact SEAEtaCuspGrowth.series_value_continuous_at_zero
    (fun n => (PowerSeries.pentagonalSeries ℂ).coeff n) (1/4) (by norm_num)
    (euler_coeff_abs_summable (1/4) (by norm_num [norm_div]))

theorem euler_zero : eulerFunction (0 : ℂ) = 1 := by
  unfold eulerFunction
  rw [tsum_eq_single 0]
  · simpa only [pow_zero, mul_one, SEAEtaFormalUnit.etaCoefficients] using
      SEAEtaFormalUnit.eta_constant (R := ℂ)
  · intro n hn
    simp [zero_pow hn]

theorem q_limit : Filter.Tendsto (fun z : UpperHalfPlane => q (z : ℂ))
    UpperHalfPlane.atImInfty (nhds (0 : ℂ)) := by
  simpa only [q] using UpperHalfPlane.qParam_tendsto_atImInfty
    (show (0 : ℝ) < 1 by norm_num)

theorem euler_q_limit : Filter.Tendsto (fun z : UpperHalfPlane => eulerFunction (q (z : ℂ)))
    UpperHalfPlane.atImInfty (nhds (1 : ℂ)) := by
  simpa only [euler_zero, Function.comp_def] using euler_continuous_at_zero.tendsto.comp q_limit

theorem source_v_positive (ell : ℕ) (greaterOne : 1 < ell) : 0 < sourceV ell := by
  have positive := Nat.mul_pos (source_s_positive ell) (show 0 < ell-1 by omega)
  have identity := source_v_pole_identity ell
  omega

theorem source_v_coprime (ell : ℕ) (prime : Nat.Prime ell) : (sourceV ell).Coprime ell := by
  apply (prime.coprime_iff_not_dvd.mpr ?_).symm
  intro divides
  have bound := Nat.le_of_dvd (source_v_positive ell prime.one_lt) divides
  have smaller := SEAEtaJTriangular.source_v_lt_ell ell prime.pos
  omega

theorem ordinary_normalized_limit (ell r : ℕ) (positive : 0 < ell) :
    Filter.Tendsto (fun z : UpperHalfPlane =>
      q ((z : ℂ)/ell) ^ sourceV ell *
        SEAEtaFricke.analyticEtaQuotient (((z : ℂ)+r)/ell) ell (sourceS ell))
      UpperHalfPlane.atImInfty (nhds ((root ell ^ (r*sourceV ell))⁻¹)) := by
  have localLimit := SEAEtaCuspGrowth.q_div_tendsto_zero ell positive
  have twistLimit : Filter.Tendsto
      (fun z : UpperHalfPlane => root ell ^ r * q ((z : ℂ)/ell))
      UpperHalfPlane.atImInfty (nhds (0 : ℂ)) := by
    simpa only [mul_zero] using localLimit.const_mul (root ell ^ r)
  have numerator := euler_continuous_at_zero.tendsto.comp twistLimit
  rw [euler_zero] at numerator
  have ratio := (numerator.div euler_q_limit (by norm_num : (1 : ℂ) ≠ 0)).pow (2*sourceS ell)
  have limit := ratio.div_const (root ell ^ (r*sourceV ell))
  simp only [div_self (by norm_num : (1 : ℂ) ≠ 0), one_pow, one_div] at limit
  apply limit.congr'
  apply Filter.Eventually.of_forall
  intro z
  have identity := analytic_ordinary_conjugate (z : ℂ) ell r positive z.2
  have rootNonzero : root ell ^ (r*sourceV ell) ≠ 0 :=
    pow_ne_zero _ (Complex.exp_ne_zero _)
  symm
  apply (eq_div_iff rootNonzero).mpr
  change (q ((z : ℂ)/ell)^sourceV ell *
    SEAEtaFricke.analyticEtaQuotient (((z : ℂ)+r)/ell) ell (sourceS ell)) *
      root ell ^ (r*sourceV ell) =
    (eulerFunction (root ell^r*q ((z : ℂ)/ell)) / eulerFunction (q (z : ℂ)))^(2*sourceS ell)
  convert identity using 1
  ring

theorem exceptional_limit (ell : ℕ) (greaterOne : 1 < ell) :
    Filter.Tendsto (fun z : UpperHalfPlane =>
      SEAEtaFricke.analyticEtaQuotient (-1/((ell : ℂ)*(z : ℂ))) ell (sourceS ell))
      UpperHalfPlane.atImInfty (nhds (0 : ℂ)) := by
  have powLimit : Filter.Tendsto (fun z : UpperHalfPlane => q (z : ℂ)^ell)
      UpperHalfPlane.atImInfty (nhds (0 : ℂ)) := by
    simpa only [zero_pow (by omega : ell ≠ 0)] using q_limit.pow ell
  have denominatorEuler := euler_continuous_at_zero.tendsto.comp powLimit
  rw [euler_zero] at denominatorEuler
  have ratio := (euler_q_limit.div denominatorEuler (by norm_num : (1 : ℂ) ≠ 0)).pow
    (2*sourceS ell)
  have qPower := q_limit.pow (sourceV ell)
  simp only [zero_pow (Nat.ne_of_gt (source_v_positive ell greaterOne))] at qPower
  have limit := (qPower.const_mul ((ell : ℂ)^sourceS ell)).div ratio (by norm_num)
  simp only [mul_zero, div_self (by norm_num : (1 : ℂ) ≠ 0), one_pow, zero_div] at limit
  apply limit.congr'
  apply Filter.Eventually.of_forall
  intro z
  have identity := analytic_exceptional_conjugate (z : ℂ) ell (by omega) z.2
  have denominatorNonzero :
      (eulerFunction (q (z : ℂ)) / eulerFunction (q (z : ℂ)^ell))^(2*sourceS ell) ≠ 0 := by
    apply pow_ne_zero
    apply div_ne_zero (euler_at_q_ne_zero (z : ℂ) z.2)
    rw [← q_scaled]
    exact euler_at_q_ne_zero _ (SEAEtaFricke.scaled_upper _ ell (by omega) z.2)
  exact ((eq_div_iff denominatorNonzero).mpr identity).symm

noncomputable def leadingConstant (ell : ℕ) : Option (Fin ell) → ℂ
  | none => 0
  | some r => (root ell ^ (r.val*sourceV ell))⁻¹

theorem conjugate_normalized_limit (ell : ℕ) (greaterOne : 1 < ell)
    (index : Option (Fin ell)) :
    Filter.Tendsto (fun z : UpperHalfPlane => q ((z : ℂ)/ell)^sourceV ell * conjugate ell z index)
      UpperHalfPlane.atImInfty (nhds (leadingConstant ell index)) := by
  cases index with
  | some r => exact ordinary_normalized_limit ell r.val (by omega)
  | none =>
    have leftLimit := (SEAEtaCuspGrowth.q_div_tendsto_zero ell (by omega)).pow (sourceV ell)
    have limit := leftLimit.mul (exceptional_limit ell greaterOne)
    simpa only [zero_pow (Nat.ne_of_gt (source_v_positive ell greaterOne)), mul_zero,
      leadingConstant, conjugate] using limit

theorem leading_constant_injective (ell : ℕ) (prime : Nat.Prime ell) :
    Function.Injective (leadingConstant ell) := by
  intro r s same
  have nonzero (k : ℕ) : (root ell ^ k)⁻¹ ≠ 0 :=
    inv_ne_zero (pow_ne_zero _ (Complex.exp_ne_zero _))
  cases r with
  | none =>
    cases s with
    | none => rfl
    | some s => exact ((nonzero _ ) same.symm).elim
  | some r =>
    cases s with
    | none => exact ((nonzero _) same).elim
    | some s =>
      congr 1
      apply Fin.ext
      have samePowers := inv_inj.mp same
      have primitive := (root_primitive ell prime.pos).pow_of_coprime
        (sourceV ell) (source_v_coprime ell prime)
      apply primitive.pow_inj r.isLt s.isLt
      simpa only [← pow_mul, Nat.mul_comm] using samePowers

/-- All ell+1 analytic eta values are pairwise distinct throughout a
sufficiently high cusp neighbourhood, not only at a sampled parameter. -/
theorem eventually_conjugate_injective (ell : ℕ) (prime : Nat.Prime ell) :
    ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty, Function.Injective (conjugate ell z) := by
  have pairs : ∀ r s : Option (Fin ell), ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      conjugate ell z r = conjugate ell z s → r = s := by
    intro r s
    by_cases same : r = s
    · exact Filter.Eventually.of_forall (fun _ _ => same)
    · have constants : leadingConstant ell r - leadingConstant ell s ≠ 0 :=
        sub_ne_zero.mpr (fun h => same (leading_constant_injective ell prime h))
      have difference := ((conjugate_normalized_limit ell prime.one_lt r).sub
        (conjugate_normalized_limit ell prime.one_lt s)).eventually_ne constants
      filter_upwards [difference] with z hz eq
      exact (hz (by simp [eq])).elim
  exact Filter.eventually_all.mpr (fun r => Filter.eventually_all.mpr (pairs r))

theorem eventually_universal_fiber_separable (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell) :
    ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      (SEAEtaUniversalNewton59.fiber ell terms (SEAEtaJAnalytic.analyticJQuotient z)).Separable := by
  filter_upwards [eventually_conjugate_injective ell prime] with z hz
  rw [SEAEtaUniversalNewton59.complex_fiber_is_actual_norm zeta ell terms prime primitive z]
  exact Polynomial.separable_prod_X_sub_C_iff.mpr hz

end Cryptopals.SEAEtaCuspSeparation59
