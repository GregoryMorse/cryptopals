import SEAElkiesCyclicKernel
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Velu.Descent

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! A base-field polynomial whose roots are exactly the nonzero points of a
cyclic kernel makes that kernel stable under every base-field automorphism.
Consequently the actual Vélu quotient descends even when no generator of the
kernel is rational. This is separate from identifying its coefficients. -/
namespace Cryptopals.SEAVeluKernelDescent

open Polynomial Cryptopals.SEAElkiesCyclicKernel
open WeierstrassCurve.Affine

variable {F K : Type*} [Field F] [Field K] [Algebra F K]
  [DecidableEq K]

omit [DecidableEq K] in
theorem base_polynomial_root_stable (H : Polynomial F)
    (sigma : K ≃ₐ[F] K) (x : K)
    (root : (H.map (algebraMap F K)).eval x = 0) :
    (H.map (algebraMap F K)).eval (sigma x) = 0 := by
  have fixed : ∀ c : F, sigma (algebraMap F K c) = algebraMap F K c :=
    sigma.commutes
  have mapped : (H.map (algebraMap F K)).map (sigma : K →+* K) =
      H.map (algebraMap F K) := by
    rw [Polynomial.map_map]
    congr 1
    exact RingHom.ext fun c => fixed c
  have evaluated := Polynomial.eval_map_apply (p := H.map (algebraMap F K))
    (f := (sigma : K →+* K)) x
  rw [mapped] at evaluated
  have hco : (sigma : K →+* K) x = sigma x := rfl
  simpa only [hco, root, map_zero] using evaluated

theorem cyclic_kernel_galois_stable
    (W : WeierstrassCurve F) [W.IsElliptic]
    (P : (W⁄K).toAffine.Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1)
    (H : Polynomial F)
    (kernel : H.map (algebraMap F K) = cyclicKernel Point.xCoord P d)
    (fibers : ∀ Q R : (W⁄K).toAffine.Point,
      Q ≠ 0 → R ≠ 0 → Point.xCoord Q = Point.xCoord R →
        Q = R ∨ Q = -R)
    (sigma : K ≃ₐ[F] K) :
    ∀ Q : (W⁄K).toAffine.Point,
      Q ∈ AddSubgroup.zmultiples P →
        Multiplicative.toAdd (W.pointGaloisAction sigma) Q ∈
          AddSubgroup.zmultiples P := by
  intro Q member
  by_cases zero : Q = 0
  · subst Q
    simp
  have root : (H.map (algebraMap F K)).eval (Point.xCoord Q) = 0 := by
    rw [kernel]
    exact (cyclic_kernel_root_iff P d order Point.xCoord
      Point.xCoord_neg fibers Q zero).mpr member
  let R := Multiplicative.toAdd (W.pointGaloisAction sigma) Q
  have nonzero : R ≠ 0 := by
    intro h
    apply zero
    exact (Multiplicative.toAdd (W.pointGaloisAction sigma)).injective
      (by simpa [R] using h)
  have xmap : Point.xCoord R = sigma (Point.xCoord Q) := by
    simp [R, WeierstrassCurve.pointGaloisAction_apply]
  have rootR : (H.map (algebraMap F K)).eval (Point.xCoord R) = 0 := by
    rw [xmap]
    exact base_polynomial_root_stable H sigma _ root
  rw [kernel] at rootR
  exact (cyclic_kernel_root_iff P d order Point.xCoord
    Point.xCoord_neg fibers R nonzero).mp rootR

theorem cyclic_quotient_descends
    (W : WeierstrassCurve F) [W.IsElliptic] [IsGalois F K]
    (P : (W⁄K).toAffine.Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1)
    (H : Polynomial F)
    (kernel : H.map (algebraMap F K) = cyclicKernel Point.xCoord P d)
    (fibers : ∀ Q R : (W⁄K).toAffine.Point,
      Q ≠ 0 → R ≠ 0 → Point.xCoord Q = Point.xCoord R →
        Q = R ∨ Q = -R) :
    let e := Point.equivBaseChangeSelf (W⁄K).toAffine
    letI := cyclicFintype (e P) d (by simpa using order)
    ∃ V : WeierstrassCurve F,
      V⁄K = veluCurve (W⁄K).toAffine
        (AddSubgroup.zmultiples (e P)) := by
  let e := Point.equivBaseChangeSelf (W⁄K).toAffine
  letI := cyclicFintype (e P) d (by simpa using order)
  apply WeierstrassCurve.exists_baseChange_eq_veluCurve
  intro sigma Q member
  have original : Q ∈ AddSubgroup.zmultiples P :=
    (transport_cyclic_membership e P Q).mp member
  have stable := cyclic_kernel_galois_stable W P d order H kernel fibers
    sigma Q original
  exact (transport_cyclic_membership e P _).mpr stable

/-- The same descent theorem when an extension curve is presented by an
equal, but syntactically different, Weierstrass record. This is needed for
the source's `shortCurve` constructor. -/
theorem cyclic_quotient_descends_of_curve_eq
    (W : WeierstrassCurve F) [W.IsElliptic] [IsGalois F K]
    (C : WeierstrassCurve.Affine K)
    (curve : (W⁄K).toAffine = C)
    [C.IsElliptic]
    (P : C.Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1)
    (H : Polynomial F)
    (kernel : H.map (algebraMap F K) = cyclicKernel Point.xCoord P d)
    (fibers : ∀ Q R : C.Point,
      Q ≠ 0 → R ≠ 0 → Point.xCoord Q = Point.xCoord R →
        Q = R ∨ Q = -R) :
    let e := Point.equivBaseChangeSelf C
    letI := cyclicFintype (e P) d (by simpa using order)
    ∃ V : WeierstrassCurve F,
      V⁄K = veluCurve C (AddSubgroup.zmultiples (e P)) := by
  subst C
  exact cyclic_quotient_descends W P d order H kernel fibers

end Cryptopals.SEAVeluKernelDescent
