import SEAComplexNormalizedPointNegation
import Mathlib.Tactic

set_option autoImplicit false

/-! The Weierstrass cubic gives a differential relation. Analytic
continuation across the zeros of `℘'` turns it into a global second-derivative
identity, and differentiation gives the third-derivative identity. These
identities are inputs to, not substitutes for, the arbitrary addition law. -/
namespace Cryptopals.SEAComplexWeierstrassDifferential

open SEAComplexPeriodPair
open scoped Topology

private noncomputable def cubicRelation (α : UpperHalfPlane) (z : ℂ) : ℂ :=
  (basePeriodPair α).derivWeierstrassP z ^ 2 -
    4 * (basePeriodPair α).weierstrassP z ^ 3 +
    (basePeriodPair α).g₂ * (basePeriodPair α).weierstrassP z +
    (basePeriodPair α).g₃

private theorem cubicRelation_eventually_zero (α : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ (basePeriodPair α).lattice) :
    cubicRelation α =ᶠ[𝓝 z] fun _ => 0 := by
  filter_upwards [((basePeriodPair α).isClosed_lattice.isOpen_compl.mem_nhds regular)]
    with w hw
  simp only [cubicRelation]
  rw [(basePeriodPair α).derivWeierstrassP_sq w hw]
  ring

theorem normalized_cubic_derivative_relation (α : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ (basePeriodPair α).lattice) :
    2 * (basePeriodPair α).derivWeierstrassP z *
        deriv (basePeriodPair α).derivWeierstrassP z -
      12 * (basePeriodPair α).weierstrassP z ^ 2 *
        (basePeriodPair α).derivWeierstrassP z +
      (basePeriodPair α).g₂ *
        (basePeriodPair α).derivWeierstrassP z = 0 := by
  have hp : HasDerivAt (basePeriodPair α).weierstrassP
      ((basePeriodPair α).derivWeierstrassP z) z := by
    have h := ((basePeriodPair α).analyticOnNhd_weierstrassP z regular).differentiableAt.hasDerivAt
    simpa only [(basePeriodPair α).deriv_weierstrassP] using h
  have hd : HasDerivAt (basePeriodPair α).derivWeierstrassP
      (deriv (basePeriodPair α).derivWeierstrassP z) z :=
    ((basePeriodPair α).analyticOnNhd_derivWeierstrassP z regular).differentiableAt.hasDerivAt
  have hderiv : HasDerivAt (cubicRelation α)
      (2 * (basePeriodPair α).derivWeierstrassP z *
          deriv (basePeriodPair α).derivWeierstrassP z -
        12 * (basePeriodPair α).weierstrassP z ^ 2 *
          (basePeriodPair α).derivWeierstrassP z +
        (basePeriodPair α).g₂ *
          (basePeriodPair α).derivWeierstrassP z) z := by
    unfold cubicRelation
    convert (((hd.pow 2).sub ((hp.pow 3).const_mul 4)).add
      (hp.const_mul (basePeriodPair α).g₂)).add_const (basePeriodPair α).g₃ using 1
    ring
  have zeroDeriv : deriv (cubicRelation α) z = 0 := by
    rw [(cubicRelation_eventually_zero α z regular).deriv_eq]
    exact deriv_const z 0
  exact hderiv.deriv.symm.trans zeroDeriv

theorem normalized_second_derivative_product (α : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ (basePeriodPair α).lattice) :
    (basePeriodPair α).derivWeierstrassP z *
      (2 * deriv (basePeriodPair α).derivWeierstrassP z -
        12 * (basePeriodPair α).weierstrassP z ^ 2 +
        (basePeriodPair α).g₂) = 0 := by
  linear_combination normalized_cubic_derivative_relation α z regular

theorem normalized_second_derivative_of_noncritical (α : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ (basePeriodPair α).lattice)
    (noncritical : (basePeriodPair α).derivWeierstrassP z ≠ 0) :
    deriv (basePeriodPair α).derivWeierstrassP z =
      6 * (basePeriodPair α).weierstrassP z ^ 2 -
        (basePeriodPair α).g₂ / 2 := by
  have factor := normalized_second_derivative_product α z regular
  have residual := (mul_eq_zero.mp factor).resolve_left noncritical
  linear_combination (1 / 2 : ℂ) * residual

theorem normalized_derivative_order_zero (α : UpperHalfPlane) :
    meromorphicOrderAt (basePeriodPair α).derivWeierstrassP 0 = -3 := by
  rw [← (basePeriodPair α).deriv_weierstrassP]
  have order := meromorphicOrderAt_deriv_eq_sub_one
    (f := (basePeriodPair α).weierstrassP) (x := (0 : ℂ))
    (n := (-2 : ℤ)) (by norm_num)
    ((basePeriodPair α).order_weierstrassP 0 (zero_mem _))
  simpa using order

theorem normalized_derivative_eventually_ne_zero (α : UpperHalfPlane) :
    ∀ᶠ z in 𝓝[≠] (0 : ℂ),
      (basePeriodPair α).derivWeierstrassP z ≠ 0 := by
  have finite : meromorphicOrderAt
      (basePeriodPair α).derivWeierstrassP 0 ≠ ⊤ := by
    rw [normalized_derivative_order_zero]
    exact WithTop.coe_ne_top
  exact (meromorphicOrderAt_ne_top_iff_eventually_ne_zero
    ((basePeriodPair α).meromorphic_derivWeierstrassP 0)).mp finite

private noncomputable def secondDerivativeResidual (α : UpperHalfPlane) (z : ℂ) : ℂ :=
  2 * deriv (basePeriodPair α).derivWeierstrassP z -
    12 * (basePeriodPair α).weierstrassP z ^ 2 +
    (basePeriodPair α).g₂

theorem normalized_second_derivative (α : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ (basePeriodPair α).lattice) :
    deriv (basePeriodPair α).derivWeierstrassP z =
      6 * (basePeriodPair α).weierstrassP z ^ 2 -
        (basePeriodPair α).g₂ / 2 := by
  let L := basePeriodPair α
  have hNearRegular : ∀ᶠ w in 𝓝[≠] (0 : ℂ), w ∉ L.lattice := by
    have hOpen := L.compl_lattice_sdiff_singleton_mem_nhds 0
    have hOpen' : ∀ᶠ w in 𝓝[≠] (0 : ℂ), w ∈ ((L.lattice : Set ℂ) \ {0})ᶜ :=
      Filter.Eventually.filter_mono nhdsWithin_le_nhds hOpen
    filter_upwards [hOpen', self_mem_nhdsWithin]
      with w hw hne
    have hne' : w ≠ 0 := by simpa using hne
    exact fun hl => hw ⟨hl, by simp [hne']⟩
  obtain ⟨x, hxRegular, hxNonzero⟩ :=
    (hNearRegular.and (normalized_derivative_eventually_ne_zero α)).exists
  have hAnalytic : AnalyticOnNhd ℂ (secondDerivativeResidual α) (L.lattice : Set ℂ)ᶜ := by
    unfold secondDerivativeResidual
    have hp := L.analyticOnNhd_weierstrassP
    have hdp := L.analyticOnNhd_derivWeierstrassP
    have hddp := hdp.deriv
    fun_prop (disch := assumption)
  have hConnected : IsPreconnected (L.lattice : Set ℂ)ᶜ := by
    refine (Set.Countable.isConnected_compl_of_one_lt_rank (by simp) ?_).2
    exact countable_of_Lindelof_of_discrete (X := L.lattice)
  have hNearNonzero : ∀ᶠ w in 𝓝 x, L.derivWeierstrassP w ≠ 0 :=
    (L.analyticOnNhd_derivWeierstrassP x hxRegular).continuousAt.eventually_ne hxNonzero
  have hResidualNear : secondDerivativeResidual α =ᶠ[𝓝 x] fun _ => 0 := by
    filter_upwards [hNearNonzero, L.isClosed_lattice.isOpen_compl.mem_nhds hxRegular]
      with w hwNonzero hwRegular
    exact (mul_eq_zero.mp (normalized_second_derivative_product α w hwRegular)).resolve_left
      hwNonzero
  have hResidualZero :=
    hAnalytic.eqOn_zero_of_preconnected_of_eventuallyEq_zero hConnected hxRegular
      hResidualNear regular
  dsimp [secondDerivativeResidual] at hResidualZero
  linear_combination (1 / 2 : ℂ) * hResidualZero

theorem normalized_third_derivative (α : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ (basePeriodPair α).lattice) :
    deriv (deriv (basePeriodPair α).derivWeierstrassP) z =
      12 * (basePeriodPair α).weierstrassP z *
        (basePeriodPair α).derivWeierstrassP z := by
  let L := basePeriodPair α
  have hp : HasDerivAt L.weierstrassP (L.derivWeierstrassP z) z := by
    have h := (L.analyticOnNhd_weierstrassP z regular).differentiableAt.hasDerivAt
    simpa only [L.deriv_weierstrassP] using h
  have hRight : HasDerivAt
      (fun w => 6 * L.weierstrassP w ^ 2 - L.g₂ / 2)
      (12 * L.weierstrassP z * L.derivWeierstrassP z) z := by
    convert ((hp.pow 2).const_mul 6).sub_const (L.g₂ / 2) using 1
    ring
  have hNear :
      (fun w => deriv L.derivWeierstrassP w) =ᶠ[𝓝 z]
        (fun w => 6 * L.weierstrassP w ^ 2 - L.g₂ / 2) := by
    filter_upwards [L.isClosed_lattice.isOpen_compl.mem_nhds regular] with w hw
    exact normalized_second_derivative α w hw
  rw [hNear.deriv_eq]
  exact hRight.deriv

end Cryptopals.SEAComplexWeierstrassDifferential
