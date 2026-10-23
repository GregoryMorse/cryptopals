import SEAScaledCurvePoints59

set_option autoImplicit false

/-! The rational canonical j-model is an actual change of curve model over
a field containing the explicitly chosen square root. The transported
point group preserves exact torsion order and the rational x-kernel scale. -/
namespace Cryptopals.SEACanonicalCurveTransport59

open QuadraticTwistCount SEAElkiesCyclicKernel SEAEtaCanonicalModel59
open SEAScaledCurvePoints59 WeierstrassCurve WeierstrassCurve.Affine

variable {F : Type*} [Field F] [NeZero (2 : F)] [NeZero (3 : F)]

omit [NeZero (2 : F)] [NeZero (3 : F)] in
theorem short_curve_discriminant (a b : F) :
    (shortCurve a b).Δ = -16 * cubicDiscriminant a b := by
  simp only [shortCurve, WeierstrassCurve.Δ, WeierstrassCurve.b₂,
    WeierstrassCurve.b₄, WeierstrassCurve.b₆, WeierstrassCurve.b₈, cubicDiscriminant]
  ring

omit [NeZero (2 : F)] [NeZero (3 : F)] in
theorem short_curve_cubic_discriminant_nonzero (a b : F) [(shortCurve a b).IsElliptic] :
    cubicDiscriminant a b ≠ 0 := by
  intro zero
  have h := (shortCurve a b).isUnit_Δ.ne_zero
  rw [short_curve_discriminant, zero, mul_zero] at h
  exact h rfl

omit [NeZero (3 : F)] in
theorem short_curve_j (a b : F) [(shortCurve a b).IsElliptic] :
    jInvariant a b = (shortCurve a b).j := by
  have fourth : (shortCurve a b).c₄ = -48 * a := by
    simp only [shortCurve, WeierstrassCurve.c₄, WeierstrassCurve.b₂, WeierstrassCurve.b₄]
    ring
  have sixteen : (16 : F) ≠ 0 := by
    convert pow_ne_zero 4 (NeZero.ne (2 : F)) using 1
    norm_num
  rw [WeierstrassCurve.j_eq, fourth, short_curve_discriminant]
  unfold jInvariant
  field_simp [short_curve_cubic_discriminant_nonzero a b, sixteen]
  ring

theorem canonical_curve_is_scaled (a b : F)
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b) :
    shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b)) =
      shortCurve ((u : F) ^ 4 * a) ((u : F) ^ 6 * b) := by
  rw [canonical_a_is_scaled a b smooth bNonzero,
    canonical_b_is_scaled a b smooth bNonzero, ← root]
  congr 1 <;> ring

theorem canonical_root_unit [IsAlgClosed F] (a b : F)
    (aNonzero : a ≠ 0) (bNonzero : b ≠ 0) :
    ∃ u : Fˣ, (u : F) ^ 2 = coordinateScale a b := by
  obtain ⟨u, hu⟩ := IsAlgClosed.exists_pow_nat_eq
    (coordinateScale a b) (by decide : 0 < 2)
  have hzero : u ≠ 0 := by
    intro zero
    rw [zero, zero_pow (by decide : 2 ≠ 0)] at hu
    exact coordinate_scale_nonzero a b aNonzero bNonzero hu.symm
  exact ⟨Units.mk0 u hzero, hu⟩

theorem canonical_is_elliptic (a b : F) [(shortCurve a b).IsElliptic]
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b) :
    (shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))).IsElliptic := by
  rw [canonical_curve_is_scaled a b smooth bNonzero u root]
  exact scaled_is_elliptic a b u

variable [DecidableEq F]

def canonicalPointScale (a b : F)
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b) :
    (shortCurve a b).Point ≃+
      (shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))).Point :=
  (pointScale a b u).trans
    (AddEquiv.cast (M := fun W : WeierstrassCurve F => W.toAffine.Point)
      (canonical_curve_is_scaled a b smooth bNonzero u root).symm)

theorem canonical_point_x (a b : F)
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) :
    Point.xCoord (canonicalPointScale a b smooth bNonzero u root P) =
      (u : F) ^ 2 * Point.xCoord P := by
  simp only [canonicalPointScale, AddEquiv.trans_apply, cast_point_x, point_scale_x]

theorem canonical_point_y (a b : F)
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) :
    Point.yCoord (canonicalPointScale a b smooth bNonzero u root P) =
      (u : F) ^ 3 * Point.yCoord P := by
  simp only [canonicalPointScale, AddEquiv.trans_apply, cast_point_y, point_scale_y]

theorem canonical_point_x_rational (a b : F)
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) :
    Point.xCoord (canonicalPointScale a b smooth bNonzero u root P) =
      coordinateScale a b * Point.xCoord P := by
  rw [canonical_point_x, root]

theorem canonical_point_order (a b : F)
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) :
    addOrderOf (canonicalPointScale a b smooth bNonzero u root P) = addOrderOf P :=
  (canonicalPointScale a b smooth bNonzero u root).addOrderOf_eq P

theorem canonical_half_x (a b : F)
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) (d : Nat) (i : Fin d) :
    Point.xCoord (halfPoint (canonicalPointScale a b smooth bNonzero u root P) d i) =
      coordinateScale a b * Point.xCoord (halfPoint P d i) := by
  rw [halfPoint, ← map_nsmul, canonical_point_x_rational]
  rfl

theorem canonical_half_x_sum (a b : F)
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) (d : Nat) :
    (∑ i : Fin d, Point.xCoord
      (halfPoint (canonicalPointScale a b smooth bNonzero u root P) d i)) =
      coordinateScale a b * ∑ i : Fin d, Point.xCoord (halfPoint P d i) := by
  simp only [canonical_half_x, Finset.mul_sum]

theorem canonical_kernel_root_independent (a b : F)
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u v : Fˣ) (uRoot : (u : F) ^ 2 = coordinateScale a b)
    (vRoot : (v : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) (d : Nat) :
    cyclicKernel Point.xCoord (canonicalPointScale a b smooth bNonzero u uRoot P) d =
      cyclicKernel Point.xCoord (canonicalPointScale a b smooth bNonzero v vRoot P) d := by
  simp only [cyclicKernel, canonical_half_x]

theorem canonical_kernel_eval_scale (a b : F)
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) (d : Nat) (x : F) :
    (cyclicKernel Point.xCoord (canonicalPointScale a b smooth bNonzero u root P) d).eval
        (coordinateScale a b * x) =
      coordinateScale a b ^ d * (cyclicKernel Point.xCoord P d).eval x := by
  simp only [cyclicKernel, Polynomial.eval_prod, Polynomial.eval_sub,
    Polynomial.eval_X, Polynomial.eval_C, canonical_half_x]
  calc
    _ = ∏ i : Fin d, coordinateScale a b * (x - Point.xCoord (halfPoint P d i)) := by
      apply Finset.prod_congr rfl
      intro i _
      ring
    _ = _ := by simp only [Finset.prod_mul_distrib, Finset.prod_const,
      Finset.card_univ, Fintype.card_fin]

end Cryptopals.SEACanonicalCurveTransport59
