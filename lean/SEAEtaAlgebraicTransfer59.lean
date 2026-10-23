import SEAEtaCuspSeparation59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Turn identities on all actual analytic eta conjugates into monic
polynomial divisibility.  A subsequent coefficient-ring specialization
then transfers the identity to every root of that specialized polynomial.
The analytic hypotheses concern characteristic zero; no finite-field
kernel/norm identity is assumed in the transfer theorem. -/
namespace Cryptopals.SEAEtaAlgebraicTransfer59

open Polynomial SEAEtaAnalyticExpansion SEAEtaAnalyticEvaluation
open SEAEtaCuspSeparation59 SEAEtaJAnalytic SEAEtaJUnit SEAEtaPolynomialSeries

theorem q_times_j_limit : Filter.Tendsto
    (fun z : UpperHalfPlane => q (z : ℂ) * analyticJQuotient z)
    UpperHalfPlane.atImInfty (nhds (1 : ℂ)) := by
  have near : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      2 * ‖q (z : ℂ)‖ < 1 := by
    simpa only [Nat.cast_one, div_one] using
      SEAEtaCuspGrowth.eventually_near_cusp 1 (by decide)
  obtain ⟨z₀, h₀⟩ := near.exists
  have continuous := SEAEtaCuspGrowth.series_value_continuous_at_zero
    (jUnitCoefficient (R := ℂ)) (q (z₀ : ℂ)) (SEAEtaAnalyticPowerSum.q_nonzero _)
    (j_unit_abs_summable_local z₀ h₀)
  have constant : seriesValue (jUnitCoefficient (R := ℂ)) 0 = 1 := by
    unfold seriesValue
    rw [tsum_eq_single 0]
    · simp only [pow_zero, mul_one, j_unit_constant]
    · intro n hn
      simp [zero_pow hn]
  have limit := continuous.tendsto.comp q_limit
  rw [constant] at limit
  apply limit.congr'
  filter_upwards [near] with z hz
  exact j_unit_matches_analytic_quotient_local z hz

/-- The actual j parameter eventually avoids every fixed complex value.
This is the algebraic density consequence of its simple pole at the cusp. -/
theorem eventually_j_ne (c : ℂ) :
    ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty, analyticJQuotient z ≠ c := by
  have limit := q_times_j_limit.sub (q_limit.mul_const c)
  simp only [zero_mul, sub_zero] at limit
  have nonzero := limit.eventually_ne (by norm_num : (1 : ℂ) ≠ 0)
  filter_upwards [nonzero] with z hz equal
  exact (hz (by simp [equal])).elim

theorem polynomial_zero_of_eventual_j_identity (p : ℂ[X])
    (vanishes : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      p.eval (analyticJQuotient z) = 0) : p = 0 := by
  classical
  by_contra nonzero
  have avoids : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      ∀ r ∈ p.roots.toFinset, analyticJQuotient z ≠ r :=
    Filter.eventually_all_finset p.roots.toFinset |>.mpr (fun r _ => eventually_j_ne r)
  obtain ⟨z, hz, hv⟩ := (avoids.and vanishes).exists
  have member : analyticJQuotient z ∈ p.roots.toFinset := by
    rw [Multiset.mem_toFinset, Polynomial.mem_roots nonzero]
    exact hv
  exact hz _ member rfl

noncomputable def evaluation {R : Type*} [CommRing R] (f : R →+* ℂ)
    (z : UpperHalfPlane) : R[X] →+* ℂ :=
  Polynomial.eval₂RingHom f (analyticJQuotient z)

/-- Monic division and cusp density promote the actual complex
conjugate identities to a coefficient-ring divisibility certificate.
In particular, coefficients can lie in an integer localization, where
both the complex embedding and admissible finite-field maps exist. -/
theorem norm_dvd_of_analytic_identities {R : Type*} [CommRing R] [Nontrivial R]
    (f : R →+* ℂ) (injective : Function.Injective f)
    (ell : ℕ) (prime : Nat.Prime ell)
    (norm p : Polynomial (Polynomial R)) (monic : norm.Monic)
    (degree : norm.natDegree = ell+1)
    (actualNorm : ∀ z : UpperHalfPlane,
      norm.map (evaluation f z) = ∏ index : Option (Fin ell),
        (Polynomial.X - Polynomial.C (SEAEtaAnalyticNorm.conjugate ell z index)))
    (identities : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      ∀ index : Option (Fin ell),
        p.eval₂ (evaluation f z) (SEAEtaAnalyticNorm.conjugate ell z index) = 0) :
    norm ∣ p := by
  have notOne : norm ≠ 1 := by
    intro equal
    rw [equal, natDegree_one] at degree
    omega
  have bound : (p %ₘ norm).natDegree < ell+1 := by
    rw [← degree]
    exact natDegree_modByMonic_lt p monic notOne
  have zeroSpecialization : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      (p %ₘ norm).map (evaluation f z) = 0 := by
    filter_upwards [eventually_conjugate_injective ell prime, identities] with z hz hi
    apply Polynomial.eq_zero_of_natDegree_lt_card_of_eval_eq_zero _ hz
    · intro index
      have root : norm.eval₂ (evaluation f z) (SEAEtaAnalyticNorm.conjugate ell z index) = 0 := by
        rw [← Polynomial.eval_map, actualNorm z, Polynomial.eval_prod]
        exact Finset.prod_eq_zero (Finset.mem_univ index) (by simp)
      rw [Polynomial.eval_map, Polynomial.eval₂_modByMonic_eq_self_of_root root]
      exact hi index
    · have mapped := (show ((p %ₘ norm).map (evaluation f z)).natDegree ≤ (p %ₘ norm).natDegree
        from Polynomial.natDegree_map_le).trans_lt bound
      simpa using mapped
  apply (Polynomial.modByMonic_eq_zero_iff_dvd monic).mp
  apply Polynomial.ext
  intro k
  have zeroCoefficient : ((p %ₘ norm).coeff k).map f = 0 := by
    apply polynomial_zero_of_eventual_j_identity
    filter_upwards [zeroSpecialization] with z hz
    have h := congrArg (fun poly : ℂ[X] => poly.coeff k) hz
    simpa only [Polynomial.coeff_map, Polynomial.coeff_zero, Polynomial.eval_map,
      evaluation, Polynomial.coe_eval₂RingHom] using h
  have h : ((p %ₘ norm).coeff k).map f = (0 : R[X]).map f := by
    simpa only [Polynomial.map_zero] using zeroCoefficient
  have coefficient := Polynomial.map_injective f injective h
  simpa only [Polynomial.coeff_zero] using coefficient

/-- After the characteristic-zero identities have yielded divisibility,
any coefficient-ring map preserves them at every specialized root. This
uses a legitimate ring homomorphism, never a map from Q to a prime field. -/
theorem identity_at_specialized_root {R S : Type*} [CommRing R] [CommRing S]
    (norm p : Polynomial (Polynomial R)) (divides : norm ∣ p)
    (specialization : R[X] →+* S) (x : S)
    (root : norm.eval₂ specialization x = 0) : p.eval₂ specialization x = 0 := by
  obtain ⟨q, rfl⟩ := divides
  rw [Polynomial.eval₂_mul, root, zero_mul]

end Cryptopals.SEAEtaAlgebraicTransfer59
