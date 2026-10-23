import SEAAcceptedFiberParametrization59
import SEAComputedSubgroupFrobenius59

set_option autoImplicit false
set_option maxHeartbeats 2400000
set_option linter.style.haveILetI false

/-! Transport the constructed complete fiber onto the actual base-changed
prime-field curve, and identify its root permutation with actual torsion
Frobenius. No geometric labeling or equivariance certificate is supplied. -/
namespace Cryptopals.SEAActualFiberLabels59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaRationalExpression59 SEAEtaCanonicalModel59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACompiledDivisionTransfer59
open SEACompiledKernelProduct59 SEACompiledRecoveryAcceptance59
open SEAAcceptedFiberParametrization59 SEASplitFiber59 SEAElkiesCyclicKernel
open SEACyclicKernelFrobenius59 SEAComputedSubgroupFrobenius59
open SEAPrimeCyclicKernelExhaustive

structure CurveFiber (ell terms : Nat) {F : Type} [Field F] [DecidableEq F]
    (f : Coefficients ell →+* F) (j : F) (W : WeierstrassCurve.Affine F) where
  eta : Fin (ell+1) → F
  injective : Function.Injective eta
  factorization : SEAEtaUniversalNewton59.fiber ell terms j =
    ∏ i : Fin (ell+1), (X-C (eta i))
  accepted : ∀ i, Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
    (recoveryWitness ell terms)
  generators : Fin (ell+1) → W.Point
  orders : ∀ i, addOrderOf (generators i)=ell
  kernels : ∀ i, specializedKernel ell terms f (eta i) j =
    cyclicKernel Point.xCoord (generators i) ((ell-1)/2)
  equivalence : Fin (ell+1) ≃ OrderEllSubgroups (AddSubgroup.torsionBy W.Point (ell : Int)) ell
  subgroups : ∀ i, AddSubgroup.map (AddSubgroup.torsionBy W.Point (ell : Int)).subtype
    (equivalence i).val = AddSubgroup.zmultiples (generators i)

variable (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

theorem base_fiber_exists (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (large : 2<ell)
    (f : Coefficients ell →+* Ω p) (j : ZMod p)
    (nonzero : (Polynomial.eval₂RingHom f (algebraMap (ZMod p) (Ω p) j))
      (denominatorNorm ell terms) ≠ 0) :
    Nonempty (CurveFiber ell terms f (algebraMap (ZMod p) (Ω p) j)
      ((canonicalCurve p j)⁄(Ω p)).toAffine) := by
  rw [base_canonical_curve]
  obtain ⟨data⟩ := complete_fiber_exists ell terms large f (algebraMap (ZMod p) (Ω p) j) nonzero
  exact ⟨{
    eta := data.eta
    injective := data.injective
    factorization := data.factorization
    accepted := data.accepted
    generators := data.generators
    orders := data.orders
    kernels := data.kernels
    equivalence := data.equivalence
    subgroups := data.subgroups
  }⟩

theorem base_curve_is_elliptic (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (f : Coefficients ell →+* Ω p) (j : ZMod p)
    (nonzero : (Polynomial.eval₂RingHom f (algebraMap (ZMod p) (Ω p) j))
      (denominatorNorm ell terms) ≠ 0) : (canonicalCurve p j).IsElliptic := by
  classical
  obtain ⟨data⟩ := complete_fiber_exists ell terms large f (algebraMap (ZMod p) (Ω p) j) nonzero
  let index : Fin (ell+1) := ⟨0,by omega⟩
  have extension : ((canonicalCurve p j)⁄(Ω p)).IsElliptic := by
    rw [base_canonical_curve]
    exact accepted_canonical_is_elliptic ell terms large f (data.eta index) _ (data.accepted index)
  rw [WeierstrassCurve.isElliptic_iff,isUnit_iff_ne_zero] at extension ⊢
  intro zero
  apply extension
  change ((canonicalCurve p j).map (algebraMap (ZMod p) (Ω p))).Δ=0
  rw [WeierstrassCurve.map_Δ,zero,map_zero]

theorem subtype_frobenius_commutes (ell : Nat) [NeZero ell] (j : ZMod p)
    [(canonicalCurve p j).IsElliptic] :
    (AddSubgroup.torsionBy ((canonicalCurve p j)⁄(Ω p)).toAffine.Point (ell : Int)).subtype.comp
      ((TauCeti.Isogeny.Hom.ofIsogeny
        (TauCeti.Isogeny.baseChangeFrobenius (Ω p) (canonicalCurve p j))).torsionLinearMap ell).toAddMonoidHom =
      (pointFrobenius p (canonicalCurve p j)).toAddMonoidHom.comp
        (AddSubgroup.torsionBy ((canonicalCurve p j)⁄(Ω p)).toAffine.Point (ell : Int)).subtype := by
  ext Q
  change (((TauCeti.Isogeny.Hom.ofIsogeny
    (TauCeti.Isogeny.baseChangeFrobenius (Ω p) (canonicalCurve p j))).torsionLinearMap ell Q :
      AddSubgroup.torsionBy ((canonicalCurve p j)⁄(Ω p)).toAffine.Point (ell : Int)) :
        ((canonicalCurve p j)⁄(Ω p)).toAffine.Point) = pointFrobenius p (canonicalCurve p j) Q.val
  rw [TauCeti.Isogeny.Hom.torsionLinearMap_ofIsogeny_baseChangeFrobenius_apply,
    WeierstrassCurve.torsionGaloisAction_apply_coe]
  rfl

theorem labeled_subgroup_frobenius (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (f : Coefficients ell →+* Ω p) (j : ZMod p)
    [(canonicalCurve p j).IsElliptic]
    (data : CurveFiber ell terms f (algebraMap (ZMod p) (Ω p) j)
      ((canonicalCurve p j)⁄(Ω p)).toAffine)
    (i : Fin (ell+1)) :
    ∃ r : Fin (ell+1), data.eta r=(data.eta i)^p ∧
      AddSubgroup.map ((TauCeti.Isogeny.Hom.ofIsogeny
        (TauCeti.Isogeny.baseChangeFrobenius (Ω p) (canonicalCurve p j))).torsionLinearMap ell).toAddMonoidHom
          (data.equivalence i).val = (data.equivalence r).val := by
  classical
  have root : (SEAEtaUniversalNewton59.fiber ell terms (algebraMap (ZMod p) (Ω p) j)).IsRoot (data.eta i) :=
    (root_of_complete_factorization _ data.eta data.factorization _).mpr ⟨i,rfl⟩
  have raised := generic_root_frobenius p ell terms 1 f (data.eta i) j root
  simp only [pow_one] at raised
  obtain ⟨r,same⟩ := (root_of_complete_factorization _ data.eta data.factorization _).mp raised
  refine ⟨r,same.symm,?_⟩
  have kernelRaised : specializedKernel ell terms f ((data.eta i)^p) (algebraMap (ZMod p) (Ω p) j) =
      cyclicKernel Point.xCoord (data.generators r) ((ell-1)/2) := by rw [same,data.kernels r]
  have actual := computed_subgroup_frobenius p ell terms 1 large f (data.eta i) j
    (data.generators i) (data.generators r) (data.orders i) (data.orders r) (data.kernels i)
    (by simpa only [pow_one] using kernelRaised)
  simp only [pointFrobeniusPower,pow_one] at actual
  let T := AddSubgroup.torsionBy ((canonicalCurve p j)⁄(Ω p)).toAffine.Point (ell : Int)
  apply (AddSubgroup.map_injective T.subtype_injective)
  rw [AddSubgroup.map_map,subtype_frobenius_commutes p ell j,← AddSubgroup.map_map,
    data.subgroups i,data.subgroups r]
  exact actual

end Cryptopals.SEAActualFiberLabels59
