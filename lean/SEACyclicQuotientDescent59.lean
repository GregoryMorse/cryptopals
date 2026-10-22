import SEARationalKernelQuotient59
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Descent
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.BaseChange.Separability
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.BaseChange.Degree

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Descend the actual Vélu morphism, rather than only its target curve.
Its invariant coordinate pullbacks give Galois equivariance, and isogeny
descent preserves both degree and separability. -/
namespace Cryptopals.SEACyclicQuotientDescent59

open WeierstrassCurve WeierstrassCurve.Affine TauCeti
open SEAElkiesCyclicKernel SEARationalKernelQuotient59

variable {F K : Type*} [Field F] [Field K] [Algebra F K]
  [IsGalois F K] [DecidableEq K]

theorem velu_isogeny_descends
    (W V : WeierstrassCurve F) [W.IsElliptic] [V.IsElliptic]
    (H : AddSubgroup ((W⁄K)⁄K).toAffine.Point) [Finite H]
    (target : V⁄K = veluCurve (W⁄K).toAffine H)
    (stable : ∀ sigma : K ≃ₐ[F] K, ∀ Q : (W⁄K).toAffine.Point,
      Point.equivBaseChangeSelf _ Q ∈ H →
      Point.equivBaseChangeSelf _
        (Multiplicative.toAdd (W.pointGaloisAction sigma) Q) ∈ H) :
    ∃ psi : Isogeny W.toAffine V.toAffine,
      psi.degree = Nat.card H ∧
      Algebra.IsSeparable psi.fieldPullback.fieldRange W.toAffine.FunctionField ∧
      (psi.map (algebraMap F K)).ker = H ∧
      (psi.map (algebraMap F K)).fieldPullback (V⁄K).toAffine.genericX =
        veluX (W⁄K).toAffine H ∧
      (psi.map (algebraMap F K)).fieldPullback (V⁄K).toAffine.genericY =
        veluY (W⁄K).toAffine H := by
  let property (T : WeierstrassCurve K) : Prop :=
    ∃ phi : Isogeny (W⁄K).toAffine T.toAffine,
      phi.degree = Nat.card H ∧ phi.ker = H ∧
      Algebra.IsSeparable phi.fieldPullback.fieldRange (W⁄K).toAffine.FunctionField ∧
      phi.fieldPullback T.toAffine.genericX = veluX (W⁄K).toAffine H ∧
      phi.fieldPullback T.toAffine.genericY = veluY (W⁄K).toAffine H
  have raw : property (veluCurve (W⁄K).toAffine H) :=
    ⟨veluIsogeny (W⁄K).toAffine H, degree_veluIsogeny _ _,
      ker_veluIsogeny _ _, inferInstance,
      fieldPullback_veluIsogeny_genericX _ _, fieldPullback_veluIsogeny_genericY _ _⟩
  have transported : property (V⁄K) := Eq.mpr (congrArg property target) raw
  obtain ⟨phi, degree, kernel, separable, x, y⟩ := transported
  have equivariant : ∀ (sigma : K ≃ₐ[F] K) z,
      W.functionFieldGaloisAction sigma (phi.fieldPullback z) =
        phi.fieldPullback (V.functionFieldGaloisAction sigma z) := by
    intro sigma z
    have commute : (W.functionFieldGaloisAction sigma).toRingHom.comp
        phi.fieldPullback.toRingHom = phi.fieldPullback.toRingHom.comp
          (V.functionFieldGaloisAction sigma).toRingHom := by
      apply FunctionField.ringHom_ext
      · intro a
        simp
      · change W.functionFieldGaloisAction sigma
          (phi.fieldPullback (V⁄K).toAffine.genericX) =
            phi.fieldPullback
              (V.functionFieldGaloisAction sigma (V⁄K).toAffine.genericX)
        rw [functionFieldGaloisAction_genericX, x,
          functionFieldGaloisAction_veluX W H (stable sigma)]
      · change W.functionFieldGaloisAction sigma
          (phi.fieldPullback (V⁄K).toAffine.genericY) =
            phi.fieldPullback
              (V.functionFieldGaloisAction sigma (V⁄K).toAffine.genericY)
        rw [functionFieldGaloisAction_genericY, y,
          functionFieldGaloisAction_veluY W H (stable sigma)]
    exact RingHom.congr_fun commute z
  obtain ⟨psi, mapped, _⟩ :=
    (Isogeny.existsUnique_map_eq_iff_galoisEquivariant W V phi).mpr equivariant
  have baseDegree : psi.degree = Nat.card H := by
    rw [← Isogeny.degree_map psi (algebraMap F K), mapped]
    exact degree
  have mappedSeparable : Algebra.IsSeparable
      (psi.map (algebraMap F K)).fieldPullback.fieldRange
        (W.toAffine.map (algebraMap F K)).FunctionField := by
    rw [mapped]
    exact separable
  let _ := mappedSeparable
  have baseSeparable := Isogeny.isSeparable_of_map psi (algebraMap F K)
  refine ⟨psi, baseDegree, baseSeparable, ?_, ?_, ?_⟩
  · exact (congrArg Isogeny.ker mapped).trans kernel
  · exact (congrArg (fun iso : Isogeny (W⁄K).toAffine (V⁄K).toAffine =>
      iso.fieldPullback (V⁄K).toAffine.genericX) mapped).trans x
  · exact (congrArg (fun iso : Isogeny (W⁄K).toAffine (V⁄K).toAffine =>
      iso.fieldPullback (V⁄K).toAffine.genericY) mapped).trans y

theorem rational_kernel_supplies_base_isogeny
    (W : WeierstrassCurve F) [W.IsElliptic]
    (P : (W⁄K).toAffine.Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1)
    (base : Polynomial F)
    (encoding : base.map (algebraMap F K) = cyclicKernel Point.xCoord P d) :
    ∃ V : WeierstrassCurve F, V.IsElliptic ∧
      ∃ psi : Isogeny W.toAffine V.toAffine,
        psi.degree = 2 * d + 1 ∧
        Algebra.IsSeparable psi.fieldPullback.fieldRange W.toAffine.FunctionField ∧
        (psi.map (algebraMap F K)).ker = AddSubgroup.zmultiples
          (Point.equivBaseChangeSelf (W⁄K).toAffine P) := by
  let e := Point.equivBaseChangeSelf (W⁄K).toAffine
  let _ := cyclicFintype (e P) d ((e.addOrderOf_eq P).trans order)
  obtain ⟨V, smooth, target, _⟩ :=
    rational_kernel_quotient_descends W P d order base encoding
  let _ := smooth
  have stable : ∀ sigma : K ≃ₐ[F] K, ∀ Q : (W⁄K).toAffine.Point,
      e Q ∈ AddSubgroup.zmultiples (e P) →
        e (Multiplicative.toAdd (W.pointGaloisAction sigma) Q) ∈
          AddSubgroup.zmultiples (e P) := by
    intro sigma Q member
    obtain ⟨n, equal⟩ := member
    have represented : Q = n • P := e.injective (by simpa using equal.symm)
    have fixed := rational_kernel_galois_stable W P d order base encoding sigma
    have image : Multiplicative.toAdd (W.pointGaloisAction sigma) Q ∈
        AddSubgroup.zmultiples P := by
      rw [← fixed]
      exact ⟨Q, ⟨n, represented.symm⟩, rfl⟩
    obtain ⟨m, equal⟩ := image
    exact ⟨m, by simpa only [map_zsmul] using congrArg e equal⟩
  obtain ⟨psi, degree, separable, kernel, _, _⟩ :=
    velu_isogeny_descends W V (AddSubgroup.zmultiples (e P)) target stable
  exact ⟨V, smooth, psi, by simpa only [Nat.card_zmultiples,
    (e.addOrderOf_eq P).trans order] using degree, separable, kernel⟩

end Cryptopals.SEACyclicQuotientDescent59
