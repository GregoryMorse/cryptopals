import SEAComplexWeierstrassNegation
import Mathlib.Tactic

/-! The concrete quotient map from the source complex torus has exactly
the indexed order-`ell` subgroup as its kernel. Under the explicit
nonzero-discriminant premise, composing with the Weierstrass point map
has precisely the same zero fiber. This does not yet assert the composite
is an elliptic-curve group homomorphism. -/
namespace Cryptopals.SEAComplexCurveKernel

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexLatticeCoordinates
open SEAComplexAllQuotientPeriods
open SEAComplexWeierstrassCurve

noncomputable def indexedTorusKernel (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    AddSubgroup (ComplexTorus τ) :=
  (analyticSuperlatticeEquiv τ ell prime index).val.map
    (QuotientAddGroup.mk' (integerLattice τ))

noncomputable def indexedTorusProjection (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    ComplexTorus τ →+
      (ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) :=
  QuotientAddGroup.map (integerLattice τ)
    (analyticSuperlatticeEquiv τ ell prime index).val
    (AddMonoidHom.id ℂ) (by
      simpa only [AddSubgroup.comap_id] using
        (analyticSuperlatticeEquiv τ ell prime index).property.1)

theorem indexedTorusProjection_ker (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (indexedTorusProjection τ ell prime index).ker =
      indexedTorusKernel τ ell prime index := by
  simp only [indexedTorusProjection, indexedTorusKernel]
  rw [QuotientAddGroup.ker_map]
  simp only [AddSubgroup.comap_id]

theorem indexedTorusKernel_lifted (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    liftedLattice τ (indexedTorusKernel τ ell prime index) =
      (analyticSuperlatticeEquiv τ ell prime index).val := by
  change (((analyticSuperlatticeEquiv τ ell prime index).val.map
    (QuotientAddGroup.mk' (integerLattice τ))).comap
      (QuotientAddGroup.mk' (integerLattice τ))) = _
  rw [QuotientAddGroup.comap_map_mk', sup_eq_right.mpr
    (analyticSuperlatticeEquiv τ ell prime index).property.1]

/-- The kernel used by the concrete quotient projection is the previously
classified analytic prime-cyclic subgroup, not merely another subgroup with
the same cardinality. -/
theorem analyticSubgroup_eq_indexedTorusKernel (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    analyticSubgroup τ ell prime index =
      indexedTorusKernel τ ell prime index := by
  have lifted : liftedLattice τ (analyticSubgroup τ ell prime index) =
      (analyticSuperlatticeEquiv τ ell prime index).val := by
    simpa only [analyticSubgroup] using
      (analytic_superlattice_is_lift τ ell prime index).symm
  calc
    analyticSubgroup τ ell prime index =
        (liftedLattice τ (analyticSubgroup τ ell prime index)).map
          (QuotientAddGroup.mk' (integerLattice τ)) :=
      (lifted_image τ _).symm
    _ = (analyticSuperlatticeEquiv τ ell prime index).val.map
          (QuotientAddGroup.mk' (integerLattice τ)) := by
      rw [lifted]
    _ = indexedTorusKernel τ ell prime index := rfl

theorem indexedTorusProjection_ker_analytic (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (indexedTorusProjection τ ell prime index).ker =
      analyticSubgroup τ ell prime index := by
  rw [indexedTorusProjection_ker,
    analyticSubgroup_eq_indexedTorusKernel]

theorem indexedTorusKernel_card (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    Nat.card (indexedTorusKernel τ ell prime index) = ell := by
  have relation := lifted_relative_index τ
    (indexedTorusKernel τ ell prime index)
  rw [indexedTorusKernel_lifted τ ell prime index] at relation
  exact relation.symm.trans
    (analyticSuperlatticeEquiv τ ell prime index).property.2

noncomputable def indexedCurvePointMap (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0) :
    ComplexTorus τ →
      WeierstrassCurve.Affine.Point (quotientCurve τ ell index) :=
  fun q => quotientCurvePoint τ ell prime index nonzero
    (indexedTorusProjection τ ell prime index q)

theorem indexedCurvePointMap_eq_zero_iff (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0)
    (q : ComplexTorus τ) :
    indexedCurvePointMap τ ell prime index nonzero q = .zero ↔
      q ∈ indexedTorusKernel τ ell prime index := by
  rw [indexedCurvePointMap,
    quotientCurvePoint_eq_zero_iff τ ell prime index nonzero,
    ← AddMonoidHom.mem_ker, indexedTorusProjection_ker]

theorem indexedCurvePointMap_neg (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0)
    (q : ComplexTorus τ) :
    indexedCurvePointMap τ ell prime index nonzero (-q) =
      -indexedCurvePointMap τ ell prime index nonzero q := by
  simp only [indexedCurvePointMap, map_neg,
    quotientCurvePoint_neg]

theorem indexedCurveZeroFiber_card (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0) :
    Nat.card {q : ComplexTorus τ //
      indexedCurvePointMap τ ell prime index nonzero q = .zero} = ell := by
  have equivalence :
      {q : ComplexTorus τ //
        indexedCurvePointMap τ ell prime index nonzero q = .zero} ≃
          indexedTorusKernel τ ell prime index :=
    Equiv.subtypeEquivProp
      (funext fun q => propext
        (indexedCurvePointMap_eq_zero_iff τ ell prime index nonzero q))
  exact (Nat.card_congr equivalence).trans
    (indexedTorusKernel_card τ ell prime index)

end Cryptopals.SEAComplexCurveKernel
