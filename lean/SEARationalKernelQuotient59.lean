import SEACyclicKernelFrobenius59
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Velu.Isogeny
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Velu.Descent

set_option autoImplicit false

/-! A rational cyclic x-kernel gives a genuine quotient whose target is
defined over the base field. No finite extension or eigenvalue witness is
assumed: every Galois automorphism preserves the subgroup because it fixes
the kernel polynomial. The resulting extension-field isogeny has its actual
degree, kernel and separable function-field extension certified. -/
namespace Cryptopals.SEARationalKernelQuotient59

open WeierstrassCurve WeierstrassCurve.Affine Polynomial TauCeti
open SEAElkiesCyclicKernel SEACyclicKernelFrobenius59

variable {F K : Type*} [Field F] [Field K] [Algebra F K] [DecidableEq K]

omit [DecidableEq K] in
theorem isElliptic_of_baseChange (V : WeierstrassCurve F)
    [smooth : (V⁄K).IsElliptic] : V.IsElliptic := by
  rw [WeierstrassCurve.isElliptic_iff, isUnit_iff_ne_zero]
  intro zero
  have mappedZero : (V⁄K).Δ = 0 := by
    simp only [WeierstrassCurve.baseChange, WeierstrassCurve.map_Δ,
      zero, map_zero]
  exact (isUnit_iff_ne_zero.mp (V⁄K).isUnit_Δ) mappedZero

theorem rational_kernel_galois_stable
    (W : WeierstrassCurve F) (P : (W⁄K).toAffine.Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1)
    (base : F[X])
    (encoding : base.map (algebraMap F K) = cyclicKernel Point.xCoord P d)
    (sigma : K ≃ₐ[F] K) :
    AddSubgroup.map
      (Multiplicative.toAdd (W.pointGaloisAction sigma)).toAddMonoidHom
      (AddSubgroup.zmultiples P) = AddSubgroup.zmultiples P := by
  apply (mapped_kernel_eq_iff
    (Multiplicative.toAdd (W.pointGaloisAction sigma)) sigma.toRingEquiv
    Point.xCoord (by intro Q; simp) Point.xCoord_neg
    (point_x_fibers _) P P d order order).mp
  rw [← encoding, Polynomial.map_map]
  congr 1
  ext value
  exact sigma.commutes value

theorem rational_kernel_quotient_descends [IsGalois F K]
    (W : WeierstrassCurve F) [W.IsElliptic]
    (P : (W⁄K).toAffine.Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1)
    (base : F[X])
    (encoding : base.map (algebraMap F K) = cyclicKernel Point.xCoord P d) :
    let e := Point.equivBaseChangeSelf (W⁄K).toAffine
    letI := cyclicFintype (e P) d ((e.addOrderOf_eq P).trans order)
    ∃ V : WeierstrassCurve F,
      V.IsElliptic ∧
      V⁄K = veluCurve (W⁄K).toAffine (AddSubgroup.zmultiples (e P)) ∧
      ∃ phi : Isogeny (W⁄K).toAffine (V⁄K).toAffine,
        phi.degree = 2 * d + 1 ∧
        phi.ker = AddSubgroup.zmultiples (e P) ∧
        Algebra.IsSeparable phi.fieldPullback.fieldRange
          (W⁄K).toAffine.FunctionField := by
  let e := Point.equivBaseChangeSelf (W⁄K).toAffine
  let _ := cyclicFintype (e P) d ((e.addOrderOf_eq P).trans order)
  have allStable : ∀ sigma : K ≃ₐ[F] K, ∀ Q : (W⁄K).toAffine.Point,
      e Q ∈ AddSubgroup.zmultiples (e P) →
        e (Multiplicative.toAdd (W.pointGaloisAction sigma) Q) ∈
          AddSubgroup.zmultiples (e P) := by
    intro sigma Q member
    obtain ⟨n, equal⟩ := member
    have represented : Q = n • P := e.injective (by simpa using equal.symm)
    have stable := rational_kernel_galois_stable W P d order base encoding sigma
    have image : Multiplicative.toAdd (W.pointGaloisAction sigma) Q ∈
        AddSubgroup.zmultiples P := by
      rw [← stable]
      exact ⟨Q, ⟨n, represented.symm⟩, rfl⟩
    obtain ⟨m, equal⟩ := image
    exact ⟨m, by simpa only [map_zsmul] using congrArg e equal⟩
  obtain ⟨V, equal⟩ := exists_baseChange_eq_veluCurve W
    (AddSubgroup.zmultiples (e P)) allStable
  have smooth : (V⁄K).IsElliptic :=
    Eq.mpr (congrArg WeierstrassCurve.IsElliptic equal) inferInstance
  let _ := smooth
  refine ⟨V, isElliptic_of_baseChange (K := K) V, equal, ?_⟩
  let property (target : WeierstrassCurve K) : Prop :=
    ∃ phi : Isogeny (W⁄K).toAffine target.toAffine,
      phi.degree = 2 * d + 1 ∧ phi.ker = AddSubgroup.zmultiples (e P) ∧
        Algebra.IsSeparable phi.fieldPullback.fieldRange (W⁄K).toAffine.FunctionField
  have built : property (veluCurve (W⁄K).toAffine (AddSubgroup.zmultiples (e P))) := by
    refine ⟨veluIsogeny (W⁄K).toAffine (AddSubgroup.zmultiples (e P)), ?_,
      ker_veluIsogeny _ _, inferInstance⟩
    rw [degree_veluIsogeny, Nat.card_zmultiples,
      (e.addOrderOf_eq P).trans order]
  have transported : property (V⁄K) := Eq.mpr (congrArg property equal) built
  exact transported

end Cryptopals.SEARationalKernelQuotient59
