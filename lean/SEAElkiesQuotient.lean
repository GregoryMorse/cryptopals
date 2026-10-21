import SEAElkiesKernel
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Velu.Isogeny
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Velu.Descent
import Mathlib.FieldTheory.Finite.GaloisField

/-! Cyclic Elkies kernels give genuine separable quotient isogenies.
The construction uses the normalized finite Velu sums, not a postulated
map with the desired degree. The eta derivatives/Weierstrass extraction
must still be identified with these normalized target coefficients.
-/
namespace Cryptopals.SEAElkiesQuotient

open WeierstrassCurve WeierstrassCurve.Affine TauCeti
open scoped WeierstrassCurve

theorem eigenline_stable {G : Type*} [AddCommGroup G]
    (map : G →+ G) (point : G) (eigenvalue : Int)
    (eigen : map point = eigenvalue • point) :
    ∀ Q ∈ AddSubgroup.zmultiples point, map Q ∈ AddSubgroup.zmultiples point := by
  intro Q member
  obtain ⟨k, rfl⟩ := member
  rw [map_zsmul, eigen, smul_smul]
  exact ⟨_, rfl⟩

theorem cyclic_finite {G : Type*} [AddGroup G] (point : G) (ell : Nat)
    (positive : 0 < ell) (order : addOrderOf point = ell) :
    Finite (AddSubgroup.zmultiples point) := by
  apply Nat.finite_of_card_ne_zero
  rw [Nat.card_zmultiples, order]
  omega

theorem cyclic_quotient {F : Type*} [Field F] [DecidableEq F]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (point : (W⁄F).toAffine.Point) (ell : Nat)
    (positive : 0 < ell) (order : addOrderOf point = ell) :
    letI := cyclic_finite point ell positive order
    ∃ V : WeierstrassCurve F, V.IsElliptic ∧
      ∃ phi : Isogeny W V.toAffine,
        phi.degree = ell ∧ phi.ker = AddSubgroup.zmultiples point ∧
        Algebra.IsSeparable phi.fieldPullback.fieldRange W.FunctionField ∧
        phi.fieldPullback V.toAffine.genericX = veluX W (AddSubgroup.zmultiples point) ∧
        phi.fieldPullback V.toAffine.genericY = veluY W (AddSubgroup.zmultiples point) := by
  let _ := cyclic_finite point ell positive order
  refine ⟨veluCurve W (AddSubgroup.zmultiples point), inferInstance,
    veluIsogeny W (AddSubgroup.zmultiples point), ?_, ?_, inferInstance, ?_, ?_⟩
  · simp [Nat.card_zmultiples, order]
  · exact ker_veluIsogeny W (AddSubgroup.zmultiples point)
  · exact fieldPullback_veluIsogeny_genericX W (AddSubgroup.zmultiples point)
  · exact fieldPullback_veluIsogeny_genericY W (AddSubgroup.zmultiples point)

theorem factor_supplies_quotient (p ell : Nat) [Fact (Nat.Prime p)]
    (a b : Int) {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K] [Algebra (ZMod p) K]
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (prime : Nat.Prime ell) (odd : ell % 2 = 1)
    (kernel : Polynomial (ZMod p)) (nonconstant : 0 < kernel.natDegree)
    (divides : kernel ∣ (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)) :
    letI := SchoofPrimeResidue.short_curve_isElliptic (K := K) p a b
    ∃ V : WeierstrassCurve K, V.IsElliptic ∧
      ∃ phi : Isogeny (QuadraticTwistCount.shortCurve (a : K) (b : K)) V.toAffine,
        phi.degree = ell ∧ Algebra.IsSeparable phi.fieldPullback.fieldRange
          (QuadraticTwistCount.shortCurve (a : K) (b : K)).FunctionField := by
  let _ := SchoofPrimeResidue.short_curve_isElliptic (K := K) p a b
  obtain ⟨x, y, nonsingular, _, order⟩ := SEAElkiesKernel.factor_supplies_point
    (K := K) p ell a b prime odd kernel nonconstant divides
  let W := QuadraticTwistCount.shortCurve (a : K) (b : K)
  let point := WeierstrassCurve.Affine.Point.some x y nonsingular
  let e := WeierstrassCurve.Affine.Point.equivBaseChangeSelf W
  obtain ⟨V, smooth, phi, degree, _, separable, _, _⟩ := cyclic_quotient W
    (e point) ell prime.pos ((e.addOrderOf_eq point).trans order)
  exact ⟨V, smooth, phi, degree, separable⟩

theorem galois_stable_of_frobenius {F K : Type*}
    [Field F] [Fintype F] [Field K] [Finite K] [DecidableEq K] [Algebra F K]
    (W : WeierstrassCurve F) [W.IsElliptic]
    (subgroup : AddSubgroup (W⁄K).toAffine.Point)
    (stable : ∀ P ∈ subgroup, Point.map (FiniteField.frobeniusAlgHom F K) P ∈ subgroup) :
    ∀ sigma : K ≃ₐ[F] K, ∀ P ∈ subgroup,
      Multiplicative.toAdd (W.pointGaloisAction sigma) P ∈ subgroup := by
  let gamma := FiniteField.frobeniusAlgEquivOfAlgebraic F K
  have first : ∀ P ∈ subgroup,
      Multiplicative.toAdd (W.pointGaloisAction gamma) P ∈ subgroup := by
    intro P member
    rw [WeierstrassCurve.pointGaloisAction_apply]
    exact stable P member
  have powers : ∀ n : Nat, ∀ P ∈ subgroup,
      Multiplicative.toAdd (W.pointGaloisAction (gamma^n)) P ∈ subgroup := by
    intro n
    induction n with
    | zero => intro P member; simpa using member
    | succ n ih =>
      intro P member
      rw [pow_succ, map_mul, toAdd_mul, AddAut.add_apply]
      exact ih _ (first P member)
  intro sigma P member
  obtain ⟨n, equal⟩ := (FiniteField.bijective_frobeniusAlgEquivOfAlgebraic_pow F K).surjective sigma
  rw [← equal]
  exact powers n P member

theorem frobenius_stable_quotient_descends {F K : Type*}
    [Field F] [Fintype F] [Field K] [Finite K] [DecidableEq K] [Algebra F K]
    (W : WeierstrassCurve F) [W.IsElliptic]
    (subgroup : AddSubgroup ((W⁄K)⁄K).toAffine.Point) [Finite subgroup]
    (stable : ∀ P : (W⁄K).toAffine.Point,
      Point.equivBaseChangeSelf _ P ∈ subgroup →
      Point.equivBaseChangeSelf _ (Point.map (FiniteField.frobeniusAlgHom F K) P) ∈ subgroup) :
    ∃ V : WeierstrassCurve F, V⁄K = veluCurve (W⁄K).toAffine subgroup := by
  have all := galois_stable_of_frobenius W
    (subgroup.comap (Point.equivBaseChangeSelf _).toAddMonoidHom) stable
  exact WeierstrassCurve.exists_baseChange_eq_veluCurve W subgroup all

theorem cyclic_eigenkernel_quotient_descends {F K : Type*}
    [Field F] [Fintype F] [Field K] [Finite K] [DecidableEq K] [Algebra F K]
    (W : WeierstrassCurve F) [W.IsElliptic]
    (point : (W⁄K).toAffine.Point) (ell : Nat) (positive : 0 < ell)
    (order : addOrderOf point = ell) (eigenvalue : Int)
    (eigen : Point.map (FiniteField.frobeniusAlgHom F K) point = eigenvalue • point) :
    let e := Point.equivBaseChangeSelf (W⁄K).toAffine
    letI := cyclic_finite (e point) ell positive ((e.addOrderOf_eq point).trans order)
    ∃ V : WeierstrassCurve F,
      V⁄K = veluCurve (W⁄K).toAffine (AddSubgroup.zmultiples (e point)) := by
  let e := Point.equivBaseChangeSelf (W⁄K).toAffine
  let _ := cyclic_finite (e point) ell positive ((e.addOrderOf_eq point).trans order)
  apply frobenius_stable_quotient_descends W (AddSubgroup.zmultiples (e point))
  intro P member
  obtain ⟨k, equal⟩ := member
  have representation : P = k • point := e.injective (by simpa using equal.symm)
  rw [representation, map_zsmul, eigen, map_zsmul, map_zsmul, smul_smul]
  exact ⟨_, rfl⟩

end Cryptopals.SEAElkiesQuotient
