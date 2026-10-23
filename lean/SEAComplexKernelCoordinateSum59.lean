import SEAComplexKernelRepresentatives59
import SEAEtaCurveTarget59
import SEAElkiesCyclicKernel

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The source coordinate-sum formula is the actual finite x-coordinate
sum of the cyclic quotient kernel. Both index branches, the zero point,
the half-kernel factor and the monic coefficient sign are accounted for. -/
namespace Cryptopals.SEAComplexKernelCoordinateSum59

open Complex UpperHalfPlane WeierstrassCurve.Affine
open SEAComplexPeriodPair SEAComplexLatticeDistribution59 SEAComplexAllQuotientPeriods
open SEAComplexIndexedDistribution59 SEAComplexKernelRepresentatives59
open SEAComplexWeightTwoDistribution59 SEAComplexOrderedG2Sum59 SEAComplexQuotientPeriods
open SEAComplexMarkedIsogeny SEAEtaCurveTarget59 SEAEtaLogDerivative59 SEAEtaActualFourthTarget59
open SEAElkiesCyclicKernel

theorem representative_zero (z : UpperHalfPlane) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) : representative z ell index 0 = 0 := by
  cases index <;> simp [representative]

theorem representative_P_sum (z : UpperHalfPlane) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) :
    (∑ k : Fin ell, (basePeriodPair z).weierstrassP (representative z ell index k)) =
      -(ell : ℂ) * periodScale * difference ell index z := by
  have levelNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  cases index with
  | some r =>
    simp only [representative]
    rw [ordinary_P_sum, G2_eq_normalized_E2, G2_eq_normalized_E2]
    have target : e2 (((z : ℂ) + r.val) / ell) =
        EisensteinSeries.E2 (ordinaryParameter z ell r) := by
      change e2 (ordinaryParameter z ell r) = _
      simp only [e2, UpperHalfPlane.ofComplex_apply]
    dsimp only [difference, targetE2]
    rw [target]
    simp only [e2, UpperHalfPlane.ofComplex_apply, periodScale]
    field_simp [levelNonzero]
    ring
  | none =>
    simp only [representative]
    rw [exceptional_P_sum, G2_eq_normalized_E2, G2_eq_normalized_E2]
    have target : e2 ((ell : ℂ) * z) =
        EisensteinSeries.E2 (SEAComplexExceptionalScale.scaledExceptionalParameter z ell) := by
      change e2 (SEAComplexExceptionalScale.scaledExceptionalParameter z ell) = _
      simp only [e2, UpperHalfPlane.ofComplex_apply]
    dsimp only [difference, targetE2]
    rw [target]
    simp only [e2, UpperHalfPlane.ofComplex_apply, periodScale]
    field_simp [levelNonzero]
    ring

theorem actual_kernel_x_sum (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    [Fintype (indexedCurveHom z ell Fact.out index).ker] :
    (∑ P : (indexedCurveHom z ell Fact.out index).ker,
      Point.xCoord (P : Point (SEAComplexJInvariant.sourceCurve z))) =
        -(ell : ℂ) * periodScale * difference ell index z := by
  classical
  let _ := indexedCosetsFintype z ell index
  let C := Cosets (basePeriodPair z) (quotientPeriodPair z ell index)
  have cosetZero : (basePeriodPair z).weierstrassP (-((0 : C).out : ℂ)) = 0 := by
    have atZero := representative_P_value z ell index (0 : Fin ell)
    rw [representative_equiv_zero, representative_zero, PeriodPair.weierstrassP_zero] at atZero
    exact atZero
  have allCoordinates (q : C) : Point.xCoord
      (latticeCosetsCurveKernelEquiv z ell index q : Point (SEAComplexJInvariant.sourceCurve z)) =
      (basePeriodPair z).weierstrassP (-(q.out : ℂ)) := by
    by_cases zero : q = 0
    · rw [zero, (latticeCosetsCurveKernelEquiv z ell index).map_zero,
        AddSubgroup.coe_zero, Point.xCoord_zero, cosetZero]
    · exact lattice_cosets_curve_kernel_xCoord z ell index q zero
  have bridge : (∑ q : C, (basePeriodPair z).weierstrassP (-(q.out : ℂ))) =
      ∑ P : (indexedCurveHom z ell Fact.out index).ker,
        Point.xCoord (P : Point (SEAComplexJInvariant.sourceCurve z)) := by
    calc
      _ = ∑ q : C, Point.xCoord (latticeCosetsCurveKernelEquiv z ell index q :
          Point (SEAComplexJInvariant.sourceCurve z)) := by
        apply Finset.sum_congr rfl
        intro q _
        exact (allCoordinates q).symm
      _ = _ := Equiv.sum_comp (latticeCosetsCurveKernelEquiv z ell index).toEquiv
        (fun P => Point.xCoord (P : Point (SEAComplexJInvariant.sourceCurve z)))
  have enumeration : (∑ k : Fin ell,
      (basePeriodPair z).weierstrassP (representative z ell index k)) =
      ∑ q : C, (basePeriodPair z).weierstrassP (-(q.out : ℂ)) := by
    calc
      _ = ∑ k : Fin ell, (basePeriodPair z).weierstrassP
          (-((representativeEquiv z ell index k).out : ℂ)) := by
        apply Finset.sum_congr rfl
        intro k _
        exact (representative_P_value z ell index k).symm
      _ = _ := Equiv.sum_comp (representativeEquiv z ell index)
        (fun q => (basePeriodPair z).weierstrassP (-(q.out : ℂ)))
  rw [← bridge, ← enumeration, representative_P_sum]

private noncomputable def subgroupEquiv {G : Type*} [AddGroup G]
    {H J : AddSubgroup G} (same : H = J) : H ≃ J := by
  subst J
  exact Equiv.refl H

@[simp] private theorem subgroupEquiv_coe {G : Type*} [AddGroup G]
    {H J : AddSubgroup G} (same : H = J) (P : H) :
    (subgroupEquiv same P : G) = (P : G) := by
  subst J
  rfl

theorem actual_half_kernel_x_sum (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    (point : Point (SEAComplexJInvariant.sourceCurve z)) (d : Nat)
    (order : addOrderOf point = 2 * d + 1)
    (kernel : AddSubgroup.zmultiples point = (indexedCurveHom z ell Fact.out index).ker) :
    (∑ i : Fin d, Point.xCoord (halfPoint point d i)) =
      -(ell : ℂ) * periodScale * difference ell index z / 2 := by
  let _ := cyclicFintype point d order
  let _ := indexedCurveKernelFintype z ell index
  have enumeration : (∑ P : AddSubgroup.zmultiples point,
      Point.xCoord (P : Point (SEAComplexJInvariant.sourceCurve z))) =
      ∑ P : (indexedCurveHom z ell Fact.out index).ker,
        Point.xCoord (P : Point (SEAComplexJInvariant.sourceCurve z)) := by
    simpa only [subgroupEquiv_coe] using Equiv.sum_comp (subgroupEquiv kernel)
      (fun P => Point.xCoord (P : Point (SEAComplexJInvariant.sourceCurve z)))
  have pairing := cyclic_subgroup_coordinate_sum point d order Point.xCoord
    Point.xCoord_zero Point.xCoord_neg
  rw [enumeration, actual_kernel_x_sum] at pairing
  apply (eq_div_iff (by norm_num : (2 : ℂ) ≠ 0)).mpr
  linear_combination -pairing

theorem actual_kernel_coefficient (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    (point : Point (SEAComplexJInvariant.sourceCurve z)) (d : Nat) (positive : 0 < d)
    (order : addOrderOf point = 2 * d + 1)
    (kernel : AddSubgroup.zmultiples point = (indexedCurveHom z ell Fact.out index).ker) :
    (cyclicKernel Point.xCoord point d).coeff (d - 1) =
      (ell : ℂ) * periodScale * difference ell index z / 2 := by
  have coefficient := coordinate_sum_from_coefficient Point.xCoord point d positive
  rw [actual_half_kernel_x_sum z ell index point d order kernel] at coefficient
  linear_combination -coefficient

/-- The exact generic source p1 formula, including the source period
scale, is the genuine half-kernel x-coordinate sum. The generated eta
relation supplies the root and derivative identities. -/
theorem actual_half_kernel_source_formula (zeta : ℂˣ) (ell verificationTerms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane)
    (point : Point (SEAComplexJInvariant.sourceCurve z)) (d : Nat)
    (order : addOrderOf point = 2 * d + 1)
    (kernel : AddSubgroup.zmultiples point = (indexedCurveHom z ell Fact.out index).ker)
    (fourNonzero : e4 z ≠ 0) (sixNonzero : SEAEtaModularDerivatives59.e6 z ≠ 0)
    (dgNonzero : SEAEtaPartialCalculus59.weightedX
      (SEAEtaGeneratedRelation59.relation zeta ell verificationTerms)
      (complexConjugate ell index) SEAEtaModularDerivatives59.jFunction z ≠ 0)
    (djNonzero : SEAEtaPartialCalculus59.weightedY
      (SEAEtaGeneratedRelation59.relation zeta ell verificationTerms)
      (complexConjugate ell index) SEAEtaModularDerivatives59.jFunction z ≠ 0) :
    let P := SEAEtaGeneratedRelation59.relation zeta ell verificationTerms
    let dg := SEAEtaPartialCalculus59.weightedX P (complexConjugate ell index)
      SEAEtaModularDerivatives59.jFunction z
    let dj := SEAEtaPartialCalculus59.weightedY P (complexConjugate ell index)
      SEAEtaModularDerivatives59.jFunction z;
    -(ell : ℂ) / 2 *
      (-12 * (periodScale ^ 3 * SEAEtaModularDerivatives59.e6 z) * dj /
        ((SEAEtaParameters.sourceS ell : ℂ) * (periodScale ^ 2 * e4 z) * dg)) =
      ∑ i : Fin d, Point.xCoord (halfPoint point d i) := by
  let P := SEAEtaGeneratedRelation59.relation zeta ell verificationTerms
  let dg := SEAEtaPartialCalculus59.weightedX P (complexConjugate ell index)
    SEAEtaModularDerivatives59.jFunction z
  let dj := SEAEtaPartialCalculus59.weightedY P (complexConjugate ell index)
    SEAEtaModularDerivatives59.jFunction z
  have relationZero := SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root
    zeta ell verificationTerms (Fact.out : Nat.Prime ell) primitive index
  have diffNonzero := SEAEtaImplicitSource59.difference_nonzero_of_source_guards
    P ell index relationZero z z.2 fourNonzero sixNonzero djNonzero
  have recovery := SEAEtaImplicitSource59.source_e2_recovered
    P ell index relationZero z z.2 fourNonzero diffNonzero dgNonzero djNonzero
  change -12 * SEAEtaModularDerivatives59.e6 z * dj /
    ((SEAEtaParameters.sourceS ell : ℂ) * e4 z * dg) = difference ell index z at recovery
  have sNonzero : (SEAEtaParameters.sourceS ell : ℂ) ≠ 0 := by
    exact_mod_cast Nat.ne_of_gt (SEAEtaParameters.source_s_positive ell)
  have scale : -12 * (periodScale ^ 3 * SEAEtaModularDerivatives59.e6 z) * dj /
      ((SEAEtaParameters.sourceS ell : ℂ) * (periodScale ^ 2 * e4 z) * dg) =
      periodScale * (-12 * SEAEtaModularDerivatives59.e6 z * dj /
        ((SEAEtaParameters.sourceS ell : ℂ) * e4 z * dg)) := by
    have dgNonzero' : dg ≠ 0 := dgNonzero
    field_simp [period_scale_nonzero, sNonzero, fourNonzero, dgNonzero']
  change -(ell : ℂ) / 2 *
    (-12 * (periodScale ^ 3 * SEAEtaModularDerivatives59.e6 z) * dj /
      ((SEAEtaParameters.sourceS ell : ℂ) * (periodScale ^ 2 * e4 z) * dg)) = _
  rw [scale, recovery, actual_half_kernel_x_sum z ell index point d order kernel]
  ring

end Cryptopals.SEAComplexKernelCoordinateSum59
