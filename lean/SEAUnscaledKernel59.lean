import SEACanonicalCurveTransport59

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! Transport the complete monic x-kernel back through the rational
canonical-coordinate scale. The chosen square root is used only for
the point isomorphism; the returned polynomial depends on the rational
scale alone, including when that scale is nonsquare in the base field. -/
namespace Cryptopals.SEAUnscaledKernel59

open Polynomial WeierstrassCurve.Affine SEAElkiesCyclicKernel
open SEAEtaCanonicalModel59 SEACanonicalCurveTransport59

variable {F E : Type*} [Field F] [Field E]

noncomputable def unscale (q : F) (d : ℕ) (K : F[X]) : F[X] :=
  C ((q⁻¹)^d)*K.comp (C q*X)

theorem unscale_map (f : F →+* E) (q : F) (d : ℕ) (K : F[X]) :
    (unscale q d K).map f=unscale (f q) d (K.map f) := by
  simp only [unscale, Polynomial.map_mul, Polynomial.map_pow, Polynomial.map_C, map_pow, map_inv₀,
    Polynomial.map_comp, Polynomial.map_X]

theorem cyclic_kernel_scale_comp {G H : Type*} [AddCommGroup G] [AddCommGroup H]
    (e : G ≃+ H) (x : G → F) (y : H → F) (q : F)
    (natural : ∀ P, y (e P)=q*x P) (P : G) (d : ℕ) :
    (cyclicKernel y (e P) d).comp (C q*X)=C (q^d)*cyclicKernel x P d := by
  classical
  have coordinates (i : Fin d) : y (halfPoint (e P) d i)=q*x (halfPoint P d i) := by
    rw [halfPoint, ← map_nsmul]
    exact natural _
  unfold cyclicKernel
  rw [Polynomial.prod_comp]
  simp only [Polynomial.sub_comp, Polynomial.X_comp, Polynomial.C_comp, coordinates]
  calc
    _ = ∏ i : Fin d, C q*(X-C (x (halfPoint P d i))) := by
      apply Finset.prod_congr rfl
      intro i _
      rw [Polynomial.C_mul]
      ring
    _ = _ := by
      rw [Finset.prod_mul_distrib]
      simp only [Finset.prod_const, Finset.card_univ, Fintype.card_fin, Polynomial.C_pow]

theorem cyclic_kernel_unscale {G H : Type*} [AddCommGroup G] [AddCommGroup H]
    (e : G ≃+ H) (x : G → F) (y : H → F) (q : F) (nonzero : q≠0)
    (natural : ∀ P, y (e P)=q*x P) (P : G) (d : ℕ) :
    unscale q d (cyclicKernel y (e P) d)=cyclicKernel x P d := by
  rw [unscale, cyclic_kernel_scale_comp e x y q natural P d,
    ← mul_assoc, ← Polynomial.C_mul, ← mul_pow, inv_mul_cancel₀ nonzero,
    one_pow, Polynomial.C_1, one_mul]

variable [DecidableEq F] [NeZero (2:F)] [NeZero (3:F)]

theorem canonical_kernel_unscale (a b : F) (smooth : cubicDiscriminant a b≠0)
    (aNonzero : a≠0) (bNonzero : b≠0) (u : Fˣ)
    (root : (u:F)^2=coordinateScale a b)
    (P : (QuadraticTwistCount.shortCurve a b).Point) (d : ℕ) :
    unscale (coordinateScale a b) d
        (cyclicKernel Point.xCoord (canonicalPointScale a b smooth bNonzero u root P) d)=
      cyclicKernel Point.xCoord P d := by
  exact cyclic_kernel_unscale (canonicalPointScale a b smooth bNonzero u root)
    Point.xCoord Point.xCoord (coordinateScale a b)
    (coordinate_scale_nonzero a b aNonzero bNonzero)
    (canonical_point_x_rational a b smooth bNonzero u root) P d

theorem canonical_kernel_unscale_back (a b : F) (smooth : cubicDiscriminant a b≠0)
    (aNonzero : a≠0) (bNonzero : b≠0) (u : Fˣ)
    (root : (u:F)^2=coordinateScale a b)
    (P : (QuadraticTwistCount.shortCurve (canonicalA (jInvariant a b))
      (canonicalB (jInvariant a b))).Point) (d : ℕ) :
    unscale (coordinateScale a b) d (cyclicKernel Point.xCoord P d)=
      cyclicKernel Point.xCoord ((canonicalPointScale a b smooth bNonzero u root).symm P) d := by
  simpa only [AddEquiv.apply_symm_apply] using canonical_kernel_unscale a b smooth
    aNonzero bNonzero u root ((canonicalPointScale a b smooth bNonzero u root).symm P) d

end Cryptopals.SEAUnscaledKernel59
