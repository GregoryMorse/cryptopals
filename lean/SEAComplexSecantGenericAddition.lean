import SEAComplexSecantGlobalAddition
import SEAComplexSecantPoint

import Mathlib.Tactic

set_option autoImplicit false

/-! The analytic secant formulas agree with both coordinates of the
translated Weierstrass point, and hence with the actual curve-group sum,
on the generic noncritical domain. -/
namespace Cryptopals.SEAComplexSecantGenericAddition

open SEAComplexPeriodPair
open SEAComplexJInvariant
open SEAComplexAnalyticPointCompatibility
open SEAComplexSecantDifferential
open SEAComplexSecantPoint
open SEAComplexSecantGlobalAddition
open scoped Topology

theorem secantDomain_isOpen (α : UpperHalfPlane) (w : ℂ) :
    IsOpen (secantDomain α w) := by
  let L := basePeriodPair α
  let E : Set ℂ := (L.lattice : Set ℂ)ᶜ
  have openE : IsOpen E := L.isClosed_lattice.isOpen_compl
  have openA : IsOpen ((fun z : ℂ => z - w) ⁻¹' E) :=
    openE.preimage (by fun_prop)
  have openB : IsOpen ((fun z : ℂ => z + w) ⁻¹' E) :=
    openE.preimage (by fun_prop)
  have hEq : secantDomain α w =
      E ∩ ((fun z : ℂ => z - w) ⁻¹' E) ∩
        ((fun z : ℂ => z + w) ⁻¹' E) := by
    ext z
    simp [secantDomain, E, L, Set.mem_preimage, and_assoc]
  rw [hEq]
  exact (openE.inter openA).inter openB

theorem normalized_secant_y_eq_translate_on_domain
    (α : UpperHalfPlane) (w z : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hcritical : (basePeriodPair α).derivWeierstrassP w ≠ 0)
    (hz : z ∈ secantDomain α w) :
    normalizedSecantY α w z =
      (basePeriodPair α).derivWeierstrassP (w + z) := by
  let L := basePeriodPair α
  have hdata := secantDomain_regular α w z hw hz
  have hEq : normalizedSecantX α w =ᶠ[𝓝 z]
      (fun t => L.weierstrassP (w + t)) := by
    filter_upwards [(secantDomain_isOpen α w).mem_nhds hz] with t ht
    exact normalized_secant_x_eq_translate_on_domain α w hw hcritical ht
  calc
    normalizedSecantY α w z = deriv (normalizedSecantX α w) z :=
      (normalized_secant_x_derivative α w z hw hdata.1 hdata.2.2).deriv.symm
    _ = deriv (fun t => L.weierstrassP (w + t)) z := hEq.deriv_eq
    _ = L.derivWeierstrassP (w + z) := by
      simp only [deriv_comp_const_add, L.deriv_weierstrassP]

theorem normalized_point_add_on_secant_domain
    (α : UpperHalfPlane) (w z : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hcritical : (basePeriodPair α).derivWeierstrassP w ≠ 0)
    (hz : z ∈ secantDomain α w) :
    normalizedPoint α (w + z) (secantDomain_regular α w z hw hz).2.1 =
      normalizedPoint α z (secantDomain_regular α w z hw hz).1 +
        normalizedPoint α w hw := by
  have hdata := secantDomain_regular α w z hw hz
  have hx := normalized_secant_x_eq_translate_on_domain α w hw hcritical hz
  have hy := normalized_secant_y_eq_translate_on_domain α w z hw hcritical hz
  calc
    normalizedPoint α (w + z) hdata.2.1 =
        WeierstrassCurve.Affine.Point.mk
          (normalized_secant_curve_equation α w z hw hdata.1 hdata.2.2) := by
      simp only [normalizedPoint, WeierstrassCurve.Affine.Point.mk,
        WeierstrassCurve.Affine.Point.some.injEq]
      constructor
      · exact hx.symm
      · rw [hy]
    _ = normalizedPoint α z hdata.1 + normalizedPoint α w hw :=
      normalized_secant_point_eq_curve_sum α w z hw hdata.1 hdata.2.2

end Cryptopals.SEAComplexSecantGenericAddition
