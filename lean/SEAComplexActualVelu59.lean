import SEAComplexIndexedDistribution59
import SEAVeluCyclicFullSums59
import SEAEtaActualDiscriminant59
import SEAComplexEllipticEtaNorm
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Velu.Isogeny

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! The normalized prime-index lattice quotient is exactly the genuine
algebraic Vélu quotient, with no unknown scaling of its differential.
The proof compares their full-kernel coefficient sums. -/
namespace Cryptopals.SEAComplexActualVelu59

open SEAComplexIndexedDistribution59
open SEAComplexMarkedKernel SEAComplexMarkedIsogeny
open SEAComplexPeriodPair SEAComplexAllQuotientPeriods
open SEAComplexJInvariant SEAComplexWeierstrassCurve
open SEAComplexLatticeDistribution59 SEAVeluCyclicFullSums59
open WeierstrassCurve WeierstrassCurve.Affine TauCeti

theorem base_change_self_nonzero_sum
    {F : Type*} [Field F] [DecidableEq F]
    (C : WeierstrassCurve.Affine F) (H : AddSubgroup C.Point)
    [Fintype H]
    [Fintype (H.map (Point.equivBaseChangeSelf C).toAddMonoidHom)]
    (value : F → F) :
    (∑ P ∈ (Finset.univ : Finset
      (H.map (Point.equivBaseChangeSelf C).toAddMonoidHom)).erase 0,
      value (Point.xCoord (P : (C⁄F).toAffine.Point))) =
    ∑ P ∈ (Finset.univ : Finset H).erase 0, value (Point.xCoord (P : C.Point)) := by
  classical
  let e := Point.equivBaseChangeSelf C
  let h := H.equivMapOfInjective e.toAddMonoidHom e.injective
  symm
  apply Finset.sum_bij (fun P _ => h P)
  · intro P member
    apply Finset.mem_erase.mpr
    refine ⟨?_, Finset.mem_univ _⟩
    intro zero
    exact (Finset.mem_erase.mp member).1 (h.injective (zero.trans h.map_zero.symm))
  · intro P _ Q _ same
    exact h.injective same
  · intro Q member
    refine ⟨h.symm Q, Finset.mem_erase.mpr ⟨?_, Finset.mem_univ _⟩, h.apply_symm_apply Q⟩
    intro zero
    exact (Finset.mem_erase.mp member).1
      ((h.apply_symm_apply Q).symm.trans ((congrArg h zero).trans h.map_zero))
  · intro P _
    change value (Point.xCoord (P : C.Point)) = value (Point.xCoord (e (P : C.Point)))
    rw [Point.xCoord_equivBaseChangeSelf]

noncomputable def indexedLiftedKernel (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    AddSubgroup ((sourceCurve z)⁄ℂ).toAffine.Point :=
  (indexedCurveHom z ell Fact.out index).ker.map
    (Point.equivBaseChangeSelf (sourceCurve z).toAffine).toAddMonoidHom

@[instance_reducible] noncomputable def indexedLiftedKernelFintype (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    Fintype (indexedLiftedKernel z ell index) := by
  let _ := indexedCurveKernelFintype z ell index
  let e := Point.equivBaseChangeSelf (sourceCurve z).toAffine
  exact Fintype.ofEquiv _
    ((indexedCurveHom z ell Fact.out index).ker.equivMapOfInjective
      e.toAddMonoidHom e.injective).toEquiv

theorem indexed_lifted_kernel_card (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    Nat.card (indexedLiftedKernel z ell index) = ell := by
  let e := Point.equivBaseChangeSelf (sourceCurve z).toAffine
  have first := Nat.card_congr
    ((indexedCurveHom z ell Fact.out index).ker.equivMapOfInjective
      e.toAddMonoidHom e.injective).toEquiv
  have second := Nat.card_congr (latticeCosetsCurveKernelEquiv z ell index).toEquiv
  exact first.symm.trans (second.symm.trans (indexed_lattice_cosets_card z ell index))

theorem quotient_curve_eq_actual_velu (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell)
    (index : Option (Fin ell)) :
    letI := indexedLiftedKernelFintype z ell index
    quotientCurve z ell index =
      veluCurve (sourceCurve z).toAffine (indexedLiftedKernel z ell index) := by
  classical
  let sourceEnumeration := indexedCurveKernelFintype z ell index
  let liftedEnumeration := indexedLiftedKernelFintype z ell index
  let C := sourceCurve z
  let H := (indexedCurveHom z ell Fact.out index).ker
  let a := C.a₄
  let b := C.a₆
  have smooth : (QuadraticTwistCount.shortCurve a b).IsElliptic := by
    change (sourceCurve z).IsElliptic
    infer_instance
  let _ := smooth
  let mappedEnumeration : Fintype (H.map (Point.equivBaseChangeSelf C.toAffine).toAddMonoidHom) :=
    indexedLiftedKernelFintype z ell index
  have raw := @actual_velu_curve_eq_prime_full_sum_target ℂ _ _ _ a b smooth ell _ large
    (indexedLiftedKernel z ell index) liftedEnumeration (indexed_lifted_kernel_card z ell index)
  have second := base_change_self_nonzero_sum C.toAffine H (fun x => 3 * x ^ 2 + a)
  have third := base_change_self_nonzero_sum C.toAffine H
    (fun x => 5 * x ^ 3 + 3 * a * x + 2 * b)
  change quotientCurve z ell index =
    @veluCurve ℂ _ _ (QuadraticTwistCount.shortCurve a b) smooth
      (indexedLiftedKernel z ell index) (@Finite.of_fintype _ liftedEnumeration)
  rw [raw]
  apply WeierstrassCurve.ext
  · rfl
  · rfl
  · rfl
  · change (quotientCurve z ell index).a₄ = a - 5 * _
    erw [second]
    exact indexed_a4_velu_finite_sum z ell index
  · change (quotientCurve z ell index).a₆ = b - 7 * _
    erw [third]
    exact indexed_a6_velu_finite_sum z ell index

theorem eta_power_eq_actual_velu_discriminant (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell)
    (index : Option (Fin ell)) :
    letI := indexedLiftedKernelFintype z ell index
    SEAEtaAnalyticNorm.conjugate ell z index ^ SEAEtaCongruenceBridge.modulus ell =
      (veluCurve (sourceCurve z).toAffine (indexedLiftedKernel z ell index)).Δ /
        (sourceCurve z).Δ := by
  let _ := indexedLiftedKernelFintype z ell index
  rw [← quotient_curve_eq_actual_velu z ell large index]
  exact SEAEtaActualDiscriminant59.eta_conjugate_power_eq_actual_discriminant_ratio
    z ell index

theorem indexed_algebraic_isogeny (z : UpperHalfPlane)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell)
    (index : Option (Fin ell)) :
    letI := indexedLiftedKernelFintype z ell index
    ∃ phi : Isogeny (sourceCurve z).toAffine (quotientCurve z ell index).toAffine,
      phi.degree = ell ∧ phi.ker = indexedLiftedKernel z ell index ∧
      Algebra.IsSeparable phi.fieldPullback.fieldRange (sourceCurve z).toAffine.FunctionField ∧
      phi.fieldPullback (quotientCurve z ell index).toAffine.genericX =
        veluX (sourceCurve z).toAffine (indexedLiftedKernel z ell index) ∧
      phi.fieldPullback (quotientCurve z ell index).toAffine.genericY =
        veluY (sourceCurve z).toAffine (indexedLiftedKernel z ell index) := by
  let _ := indexedLiftedKernelFintype z ell index
  let H := indexedLiftedKernel z ell index
  let property (V : WeierstrassCurve ℂ) : Prop :=
    ∃ phi : Isogeny (sourceCurve z).toAffine V.toAffine,
      phi.degree = ell ∧ phi.ker = H ∧
      Algebra.IsSeparable phi.fieldPullback.fieldRange (sourceCurve z).toAffine.FunctionField ∧
      phi.fieldPullback V.toAffine.genericX = veluX (sourceCurve z).toAffine H ∧
      phi.fieldPullback V.toAffine.genericY = veluY (sourceCurve z).toAffine H
  have raw : property (veluCurve (sourceCurve z).toAffine H) := by
    refine ⟨veluIsogeny (sourceCurve z).toAffine H, ?_, ker_veluIsogeny _ _,
      inferInstance, fieldPullback_veluIsogeny_genericX _ _,
      fieldPullback_veluIsogeny_genericY _ _⟩
    rw [degree_veluIsogeny, indexed_lifted_kernel_card]
  exact Eq.mpr (congrArg property (quotient_curve_eq_actual_velu z ell large index)) raw

/-- Every actual cyclic source kernel supplies a root of the computed
characteristic-zero eta fiber and a genuine algebraic quotient isogeny.
The eta power records that quotient's normalized discriminant ratio. -/
theorem every_kernel_has_eta_root_and_actual_isogeny
    (zeta : ℂˣ) (ell verificationTerms : Nat) [NeZero ell]
    [Fact (Nat.Prime ell)] (large : 2 < ell)
    (primitive : IsPrimitiveRoot zeta ell) (z : UpperHalfPlane)
    (H : SEAComplexEllipticKernelComplete.EllipticOrderEllSubgroups z ell) :
    ∃ eta : ℂ,
      Polynomial.IsRoot
        (SEAEtaNewton.assemble
          (fun i => ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i + 1),
            SEAEtaFiniteGeneratorBridge.finiteExtractedCoefficient
              zeta ell i verificationTerms k *
              SEAEtaJAnalytic.analyticJQuotient z ^
                (SEAEtaPolynomialSeries.sourceWeight ell i - k)) (ell + 1)) eta ∧
      ∃ V : WeierstrassCurve ℂ, V.IsElliptic ∧
        ∃ phi : Isogeny (sourceCurve z).toAffine V.toAffine,
          phi.degree = ell ∧
          phi.ker = H.val.map (Point.equivBaseChangeSelf (sourceCurve z).toAffine).toAddMonoidHom ∧
          Algebra.IsSeparable phi.fieldPullback.fieldRange (sourceCurve z).toAffine.FunctionField ∧
          eta ^ SEAEtaCongruenceBridge.modulus ell = V.Δ / (sourceCurve z).Δ := by
  let prime : Nat.Prime ell := Fact.out
  let e := SEAComplexEllipticEtaNorm.indexedEllipticKernelEquiv z ell prime
  let index := e.symm H
  let _ := indexedLiftedKernelFintype z ell index
  obtain ⟨phi, degree, kernel, separable, _, _⟩ := indexed_algebraic_isogeny z ell large index
  have actual : (indexedCurveHom z ell prime index).ker = H.val := by
    rw [← SEAComplexEllipticEtaNorm.indexedEllipticKernelEquiv_val z ell prime index]
    exact congrArg Subtype.val (e.apply_symm_apply H)
  refine ⟨SEAEtaAnalyticNorm.conjugate ell z index,
    SEAEtaAnalyticNorm.finite_generator_conjugate_is_root zeta ell verificationTerms
      prime primitive z index,
    quotientCurve z ell index, inferInstance, phi, degree, ?_, separable,
    SEAEtaActualDiscriminant59.eta_conjugate_power_eq_actual_discriminant_ratio z ell index⟩
  simpa only [indexedLiftedKernel, actual] using kernel

end Cryptopals.SEAComplexActualVelu59
