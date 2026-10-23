import SEAComplexLatticeDistribution59
import SEAComplexAllDiscriminant
import SEAComplexMarkedIsogeny
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.Point.Basic

set_option autoImplicit false

/-! Instantiate lattice distribution at every actual prime cyclic quotient.
The finite quotient and the source-lattice inclusion are derived from the
proved prime-superlattice classification, rather than assumed by the sums. -/
namespace Cryptopals.SEAComplexIndexedDistribution59

open SEAComplexLatticeDistribution59 SEAComplexPeriodPair
open SEAComplexAllQuotientPeriods SEAComplexLatticeNormIndex
open SEAComplexLatticeIsogeny SEAComplexLatticeCoordinates
open SEAComplexMarkedKernel SEAComplexMarkedIsogeny

private noncomputable def subgroupTransport {G : Type*} [AddGroup G]
    {H J : AddSubgroup G} (equal : H = J) : H ≃+ J := by
  subst J
  exact AddEquiv.refl H

@[simp] private theorem subgroupTransport_coe {G : Type*} [AddGroup G]
    {H J : AddSubgroup G} (equal : H = J) (x : H) :
    (subgroupTransport equal x : G) = (x : G) := by
  subst J
  rfl

noncomputable def latticeToSourceTorus (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell)) :
    (quotientPeriodPair z ell index).lattice →+ ComplexTorus z :=
  (QuotientAddGroup.mk' (integerLattice z)).comp
    (quotientPeriodPair z ell index).lattice.toAddSubgroup.subtype

theorem lattice_to_source_torus_ker (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell)) :
    (latticeToSourceTorus z ell index).ker =
      sourceSubgroup (basePeriodPair z) (quotientPeriodPair z ell index) := by
  ext point
  change (QuotientAddGroup.mk' (integerLattice z) (point : ℂ) = 0) ↔
    (point : ℂ) ∈ (basePeriodPair z).lattice
  rw [QuotientAddGroup.mk'_apply, QuotientAddGroup.eq_zero_iff]
  rw [← base_lattice_eq z]
  rfl

theorem lattice_to_source_torus_range (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    (latticeToSourceTorus z ell index).range = analyticSubgroup z ell Fact.out index := by
  rw [latticeToSourceTorus, AddMonoidHom.range_comp, AddSubgroup.range_subtype,
    quotient_period_lattice_eq_superlattice z ell Fact.out index,
    analytic_superlattice_is_lift]
  exact lifted_image z _

/-- The lattice cosets are the actual source-curve kernel points,
not merely an equally sized indexing set. -/
noncomputable def latticeCosetsCurveKernelEquiv (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    Cosets (basePeriodPair z) (quotientPeriodPair z ell index) ≃+
      (indexedCurveHom z ell Fact.out index).ker :=
  (((QuotientAddGroup.quotientAddEquivOfEq
      (lattice_to_source_torus_ker z ell index).symm).trans
      (QuotientAddGroup.quotientKerEquivRange (latticeToSourceTorus z ell index))).trans
      (subgroupTransport (lattice_to_source_torus_range z ell index))).trans
    (((sourceTorusCurveAddEquiv z).addSubgroupMap
      (analyticSubgroup z ell Fact.out index)).trans
        (subgroupTransport (indexedCurveHom_ker z ell Fact.out index).symm))

theorem lattice_cosets_curve_kernel_on_mk (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    (point : (quotientPeriodPair z ell index).lattice) :
    (latticeCosetsCurveKernelEquiv z ell index
      (QuotientAddGroup.mk' (sourceSubgroup (basePeriodPair z)
        (quotientPeriodPair z ell index)) point) :
        WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) =
      sourceTorusCurveAddEquiv z
        (QuotientAddGroup.mk' (integerLattice z) (point : ℂ)) := by
  let f := latticeToSourceTorus z ell index
  change (subgroupTransport (indexedCurveHom_ker z ell Fact.out index).symm
    ((sourceTorusCurveAddEquiv z).addSubgroupMap (analyticSubgroup z ell Fact.out index)
      (subgroupTransport (lattice_to_source_torus_range z ell index)
        (QuotientAddGroup.quotientKerEquivRange f
          (QuotientAddGroup.mk' f.ker point)))) :
      WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) = _
  erw [subgroupTransport_coe, AddEquiv.coe_addSubgroupMap_apply, subgroupTransport_coe]
  rfl

theorem lattice_cosets_curve_kernel_on_out (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    (q : Cosets (basePeriodPair z) (quotientPeriodPair z ell index)) :
    (latticeCosetsCurveKernelEquiv z ell index q :
        WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) =
      sourceTorusCurveAddEquiv z
        (QuotientAddGroup.mk' (integerLattice z) (q.out : ℂ)) := by
  have represented := lattice_cosets_curve_kernel_on_mk z ell index q.out
  simpa only [QuotientAddGroup.mk'_apply, Quotient.out_eq'] using represented

theorem lattice_cosets_curve_kernel_xCoord (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    (q : Cosets (basePeriodPair z) (quotientPeriodPair z ell index))
    (nonzero : q ≠ 0) :
    WeierstrassCurve.Affine.Point.xCoord
        (latticeCosetsCurveKernelEquiv z ell index q :
          WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) =
      (basePeriodPair z).weierstrassP (-(q.out : ℂ)) := by
  rw [lattice_cosets_curve_kernel_on_out]
  have regular : (q.out : ℂ) ∉ (basePeriodPair z).lattice := by
    intro member
    exact nonzero_coset_regular _ _ q nonzero (neg_mem member)
  change WeierstrassCurve.Affine.Point.xCoord
    (SEAComplexAnalyticPointCompatibility.normalizedTorusPoint z
      (QuotientAddGroup.mk' (basePeriodPair z).lattice.toAddSubgroup
        (q.out : ℂ))) = _
  rw [SEAComplexAnalyticPointCompatibility.normalizedTorusPoint_mk_regular z _ regular]
  simp only [SEAComplexAnalyticPointCompatibility.normalizedPoint,
    WeierstrassCurve.Affine.Point.mk, WeierstrassCurve.Affine.Point.xCoord_some,
    PeriodPair.weierstrassP_neg]

theorem source_lattice_le_indexed (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    (basePeriodPair z).lattice ≤ (quotientPeriodPair z ell index).lattice := by
  intro w member
  change w ∈ (quotientPeriodPair z ell index).lattice.toAddSubgroup
  rw [quotient_period_lattice_eq_superlattice z ell Fact.out index]
  apply (analyticSuperlatticeEquiv z ell Fact.out index).property.1
  rw [← base_lattice_eq z]
  exact member

theorem indexed_lattice_cosets_card (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    Nat.card (Cosets (basePeriodPair z) (quotientPeriodPair z ell index)) = ell := by
  let relativeIndex (small large : AddSubgroup ℂ) : Nat :=
    Nat.card (large ⧸ small.comap large.subtype)
  have exactIndex : relativeIndex (basePeriodPair z).lattice.toAddSubgroup
      (quotientPeriodPair z ell index).lattice.toAddSubgroup = ell := by
    rw [base_lattice_eq, quotient_period_lattice_eq_superlattice z ell Fact.out index]
    exact (analyticSuperlatticeEquiv z ell Fact.out index).property.2
  exact exactIndex

@[instance_reducible] noncomputable def indexedCosetsFintype (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    Fintype (Cosets (basePeriodPair z) (quotientPeriodPair z ell index)) := by
  have finite : Finite (Cosets (basePeriodPair z) (quotientPeriodPair z ell index)) :=
    Nat.finite_of_card_ne_zero
      ((indexed_lattice_cosets_card z ell index).symm ▸ (NeZero.ne ell))
  exact Fintype.ofFinite _

@[instance_reducible] noncomputable def indexedCurveKernelFintype (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    Fintype (indexedCurveHom z ell Fact.out index).ker := by
  let _ := indexedCosetsFintype z ell index
  exact Fintype.ofEquiv _ (latticeCosetsCurveKernelEquiv z ell index).toEquiv

theorem indexed_g2_finite_kernel_sum (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    letI := indexedCosetsFintype z ell index
    letI := Classical.decEq
      (Cosets (basePeriodPair z) (quotientPeriodPair z ell index))
    (quotientPeriodPair z ell index).g₂ = (basePeriodPair z).g₂ +
      ∑ q ∈ (Finset.univ : Finset
          (Cosets (basePeriodPair z) (quotientPeriodPair z ell index))).erase 0,
        (60 * (basePeriodPair z).weierstrassP (-(q.out : ℂ)) ^ 2 -
          5 * (basePeriodPair z).g₂) := by
  classical
  let _ := indexedCosetsFintype z ell index
  exact @quotient_g2_finite_sum z _ (source_lattice_le_indexed z ell index)
    (indexedCosetsFintype z ell index) (Classical.decEq _)

theorem indexed_g3_finite_kernel_sum (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    letI := indexedCosetsFintype z ell index
    letI := Classical.decEq
      (Cosets (basePeriodPair z) (quotientPeriodPair z ell index))
    (quotientPeriodPair z ell index).g₃ = (basePeriodPair z).g₃ +
      ∑ q ∈ (Finset.univ : Finset
          (Cosets (basePeriodPair z) (quotientPeriodPair z ell index))).erase 0,
        (140 * (basePeriodPair z).weierstrassP (-(q.out : ℂ)) ^ 3 -
          21 * (basePeriodPair z).g₂ * (basePeriodPair z).weierstrassP (-(q.out : ℂ)) -
            14 * (basePeriodPair z).g₃) := by
  classical
  let _ := indexedCosetsFintype z ell index
  exact @quotient_g3_finite_sum z _ (source_lattice_le_indexed z ell index)
    (indexedCosetsFintype z ell index) (Classical.decEq _)

theorem indexed_kernel_sum_reindex (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    [Fintype (indexedCurveHom z ell Fact.out index).ker]
    [DecidableEq (indexedCurveHom z ell Fact.out index).ker] (f : ℂ → ℂ) :
    letI := indexedCosetsFintype z ell index
    letI := Classical.decEq
      (Cosets (basePeriodPair z) (quotientPeriodPair z ell index))
    (∑ q ∈ (Finset.univ : Finset
        (Cosets (basePeriodPair z) (quotientPeriodPair z ell index))).erase 0,
      f ((basePeriodPair z).weierstrassP (-(q.out : ℂ)))) =
    ∑ P ∈ (Finset.univ : Finset (indexedCurveHom z ell Fact.out index).ker).erase 0,
      f (WeierstrassCurve.Affine.Point.xCoord
        (P : WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z))) := by
  let _ := indexedCosetsFintype z ell index
  let _ := Classical.decEq (Cosets (basePeriodPair z) (quotientPeriodPair z ell index))
  let e := latticeCosetsCurveKernelEquiv z ell index
  apply Finset.sum_bij (fun q _ => e q)
  · intro q member
    apply Finset.mem_erase.mpr
    refine ⟨?_, Finset.mem_univ _⟩
    intro zero
    exact (Finset.mem_erase.mp member).1 (e.injective (zero.trans e.map_zero.symm))
  · intro q _ r _ same
    exact e.injective same
  · intro P member
    refine ⟨e.symm P, Finset.mem_erase.mpr ⟨?_, Finset.mem_univ _⟩, e.apply_symm_apply P⟩
    intro zero
    exact (Finset.mem_erase.mp member).1
      ((e.apply_symm_apply P).symm.trans ((congrArg e zero).trans e.map_zero))
  · intro q member
    rw [← lattice_cosets_curve_kernel_xCoord z ell index q (Finset.mem_erase.mp member).1]

theorem indexed_a4_velu_finite_sum (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    [Fintype (indexedCurveHom z ell Fact.out index).ker]
    [DecidableEq (indexedCurveHom z ell Fact.out index).ker] :
    (SEAComplexWeierstrassCurve.quotientCurve z ell index).a₄ =
      (SEAComplexJInvariant.sourceCurve z).a₄ -
        5 * ∑ P ∈ (Finset.univ : Finset (indexedCurveHom z ell Fact.out index).ker).erase 0,
          (3 * WeierstrassCurve.Affine.Point.xCoord
            (P : WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) ^ 2 +
              (SEAComplexJInvariant.sourceCurve z).a₄) := by
  have distribution := indexed_g2_finite_kernel_sum z ell index
  rw [indexed_kernel_sum_reindex z ell index (fun x =>
    60 * x ^ 2 - 5 * (basePeriodPair z).g₂)] at distribution
  have scaled : (∑ P ∈
      (Finset.univ : Finset (indexedCurveHom z ell Fact.out index).ker).erase 0,
      (60 * WeierstrassCurve.Affine.Point.xCoord
        (P : WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) ^ 2 -
          5 * (basePeriodPair z).g₂)) =
      20 * ∑ P ∈
        (Finset.univ : Finset (indexedCurveHom z ell Fact.out index).ker).erase 0,
        (3 * WeierstrassCurve.Affine.Point.xCoord
          (P : WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) ^ 2 +
            (SEAComplexJInvariant.sourceCurve z).a₄) := by
    rw [Finset.mul_sum]
    apply Finset.sum_congr rfl
    intro P _
    simp only [SEAComplexJInvariant.sourceCurve]
    ring
  rw [scaled] at distribution
  change -(quotientPeriodPair z ell index).g₂ / 4 = _
  rw [distribution]
  change -((basePeriodPair z).g₂ + 20 * _) / 4 = -(basePeriodPair z).g₂ / 4 - 5 * _
  ring

theorem indexed_a6_velu_finite_sum (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    [Fintype (indexedCurveHom z ell Fact.out index).ker]
    [DecidableEq (indexedCurveHom z ell Fact.out index).ker] :
    (SEAComplexWeierstrassCurve.quotientCurve z ell index).a₆ =
      (SEAComplexJInvariant.sourceCurve z).a₆ -
        7 * ∑ P ∈ (Finset.univ : Finset (indexedCurveHom z ell Fact.out index).ker).erase 0,
          (5 * WeierstrassCurve.Affine.Point.xCoord
            (P : WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) ^ 3 +
            3 * (SEAComplexJInvariant.sourceCurve z).a₄ * WeierstrassCurve.Affine.Point.xCoord
              (P : WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) +
            2 * (SEAComplexJInvariant.sourceCurve z).a₆) := by
  have distribution := indexed_g3_finite_kernel_sum z ell index
  rw [indexed_kernel_sum_reindex z ell index (fun x =>
    140 * x ^ 3 - 21 * (basePeriodPair z).g₂ * x - 14 * (basePeriodPair z).g₃)] at distribution
  have scaled : (∑ P ∈
      (Finset.univ : Finset (indexedCurveHom z ell Fact.out index).ker).erase 0,
      (140 * WeierstrassCurve.Affine.Point.xCoord
        (P : WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) ^ 3 -
        21 * (basePeriodPair z).g₂ * WeierstrassCurve.Affine.Point.xCoord
          (P : WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) -
        14 * (basePeriodPair z).g₃)) =
      28 * ∑ P ∈
        (Finset.univ : Finset (indexedCurveHom z ell Fact.out index).ker).erase 0,
        (5 * WeierstrassCurve.Affine.Point.xCoord
          (P : WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) ^ 3 +
          3 * (SEAComplexJInvariant.sourceCurve z).a₄ * WeierstrassCurve.Affine.Point.xCoord
            (P : WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve z)) +
          2 * (SEAComplexJInvariant.sourceCurve z).a₆) := by
    rw [Finset.mul_sum]
    apply Finset.sum_congr rfl
    intro P _
    simp only [SEAComplexJInvariant.sourceCurve]
    ring
  rw [scaled] at distribution
  change -(quotientPeriodPair z ell index).g₃ / 4 = _
  rw [distribution]
  change -((basePeriodPair z).g₃ + 28 * _) / 4 = -(basePeriodPair z).g₃ / 4 - 7 * _
  ring

end Cryptopals.SEAComplexIndexedDistribution59
