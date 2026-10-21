import SEAComplexSecantAnalyticOrigin
import SEAComplexSecantCubic
import SEAComplexCubicSecondDerivative
import SEAComplexWeierstrassReciprocalOrder

import Mathlib.Tactic

set_option autoImplicit false

/-! The removable secant coordinate satisfies the cubic even at the
origin. At a noncritical fixed point, it therefore satisfies the same
second-order analytic equation as the translated Weierstrass function. -/
namespace Cryptopals.SEAComplexSecantSecondDerivative

open SEAComplexPeriodPair
open SEAComplexSecantDifferential
open SEAComplexSecantOrigin
open SEAComplexSecantAnalyticOrigin
open SEAComplexSecantCubic
open SEAComplexCubicSecondDerivative
open SEAComplexWeierstrassReciprocalOrder
open scoped Topology

theorem normalized_secant_origin_cubic
    (α : UpperHalfPlane) (w : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice) :
    (fun z => deriv (normalizedSecantXOrigin α w) z ^ 2) =ᶠ[𝓝 (0 : ℂ)]
      (fun z => 4 * normalizedSecantXOrigin α w z ^ 3 -
        (basePeriodPair α).g₂ * normalizedSecantXOrigin α w z -
        (basePeriodPair α).g₃) := by
  let L := basePeriodPair α
  have hregular : ∀ᶠ z in 𝓝[≠] (0 : ℂ), z ∉ L.lattice := by
    have hbase : ∀ᶠ z in 𝓝 (0 : ℂ),
        z ∈ ((L.lattice : Set ℂ) \ {0})ᶜ :=
      L.compl_lattice_sdiff_singleton_mem_nhds 0
    filter_upwards [hbase.filter_mono nhdsWithin_le_nhds,
      self_mem_nhdsWithin] with z hz hne
    exact fun hmem => hz ⟨hmem, by simpa using hne⟩
  have hdistinct : ∀ᶠ z in 𝓝[≠] (0 : ℂ),
      L.weierstrassP z ≠ L.weierstrassP w := by
    have hmer : MeromorphicAt
        (fun z : ℂ => (L.weierstrassP z - L.weierstrassP w)⁻¹) 0 := by
      fun_prop
    have hfinite : meromorphicOrderAt
        (fun z : ℂ => (L.weierstrassP z - L.weierstrassP w)⁻¹) 0 ≠ ⊤ := by
      rw [normalized_reciprocal_order_at_lattice α (L.weierstrassP w) 0 (zero_mem _)]
      exact WithTop.coe_ne_top
    have hInv := (meromorphicOrderAt_ne_top_iff_eventually_ne_zero hmer).mp hfinite
    filter_upwards [hInv] with z hnonzero
    exact fun heq => hnonzero (by simp [heq])
  have hraw : normalizedSecantXOrigin α w =ᶠ[𝓝[≠] (0 : ℂ)]
      normalizedSecantX α w := by
    filter_upwards [self_mem_nhdsWithin] with z hz
    have hz0 : z ≠ 0 := by simpa using hz
    simp [normalizedSecantXOrigin, hz0]
  have hpunctured :
      (fun z => deriv (normalizedSecantXOrigin α w) z ^ 2) =ᶠ[𝓝[≠] (0 : ℂ)]
        (fun z => 4 * normalizedSecantXOrigin α w z ^ 3 -
          L.g₂ * normalizedSecantXOrigin α w z - L.g₃) := by
    filter_upwards [hregular, hdistinct, hraw, hraw.nhdsNE_deriv]
      with z hz hdiff hvalue hderiv
    rw [hderiv, hvalue]
    exact normalized_secant_x_derivative_sq α w z hw hz hdiff
  have horigin :
      deriv (normalizedSecantXOrigin α w) 0 ^ 2 =
        4 * normalizedSecantXOrigin α w 0 ^ 3 -
          L.g₂ * normalizedSecantXOrigin α w 0 - L.g₃ := by
    rw [(normalized_secant_x_origin_derivative α w hw).deriv]
    simp only [normalizedSecantXOrigin]
    exact L.derivWeierstrassP_sq w hw
  exact eventuallyEq_nhds_of_eventuallyEq_nhdsNE hpunctured horigin

theorem normalized_secant_origin_second_derivative
    (α : UpperHalfPlane) (w : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hcritical : (basePeriodPair α).derivWeierstrassP w ≠ 0) :
    (fun z => deriv (deriv (normalizedSecantXOrigin α w)) z) =ᶠ[𝓝 (0 : ℂ)]
      (fun z => 6 * normalizedSecantXOrigin α w z ^ 2 -
        (basePeriodPair α).g₂ / 2) := by
  apply eventually_second_derivative_of_cubic
    (normalizedSecantXOrigin α w) 0
    (basePeriodPair α).g₂ (basePeriodPair α).g₃
    (normalized_secant_x_origin_analyticAt α w hw)
    (normalized_secant_origin_cubic α w hw)
  simpa only [(normalized_secant_x_origin_derivative α w hw).deriv] using hcritical

end Cryptopals.SEAComplexSecantSecondDerivative
