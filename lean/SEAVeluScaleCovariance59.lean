import SEACanonicalCurveTransport59
import SEAVeluGenericActualTargetCurve

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! Scaling the actual source point group scales the genuine cyclic Velu
target with weights four and six. The proof uses the already established
finite kernel sums, rather than supplying a proposed target as a premise. -/
namespace Cryptopals.SEAVeluScaleCovariance59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAScaledCurvePoints59 SEACanonicalCurveTransport59 SEAEtaCanonicalModel59
open SEAVeluGenericActualTargetCurve WeierstrassCurve.Affine

variable {F : Type*} [Field F] [CharZero F] [DecidableEq F]

noncomputable def selfLift (a b : F) :
    (shortCurve a b).Point ≃+ ((shortCurve a b)⁄F).toAffine.Point :=
  Point.equivBaseChangeSelf (shortCurve a b)

omit [CharZero F] in
theorem velu_curve_congr (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    {H J : AddSubgroup (W⁄F).toAffine.Point} [Finite H] [Finite J] (same : H = J) :
    veluCurve W H = veluCurve W J := by
  cases same
  rfl

omit [CharZero F] in
theorem self_lift_half_x (a b : F) (P : (shortCurve a b).Point)
    (d : Nat) (i : Fin d) :
    Point.xCoord (halfPoint (selfLift a b P) d i) = Point.xCoord (halfPoint P d i) := by
  rw [halfPoint, ← map_nsmul]
  exact Point.xCoord_equivBaseChangeSelf (shortCurve a b) _

omit [CharZero F] in
theorem self_lift_kernel (a b : F) (P : (shortCurve a b).Point) (d : Nat) :
    cyclicKernel Point.xCoord (selfLift a b P) d = cyclicKernel Point.xCoord P d := by
  simp only [cyclicKernel, self_lift_half_x]

theorem actual_velu_half_sums (a b : F) [(shortCurve a b).IsElliptic]
    (P : (shortCurve a b).Point) (d : Nat) (order : addOrderOf P = 2 * d + 1) :
    letI := cyclicFintype (selfLift a b P) d
      (((selfLift a b).addOrderOf_eq P).trans order)
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples (selfLift a b P))
    W.a₄ = a - 5 * (6 * (∑ i : Fin d, Point.xCoord (halfPoint P d i) ^ 2) +
      2 * a * (d : F)) ∧
    W.a₆ = b - 7 * (10 * (∑ i : Fin d, Point.xCoord (halfPoint P d i) ^ 3) +
      6 * a * (∑ i : Fin d, Point.xCoord (halfPoint P d i)) + 4 * b * (d : F)) := by
  have raw := actual_velu_curve_coefficients_at_limit a b (selfLift a b P) d 7
    (by decide) (((selfLift a b).addOrderOf_eq P).trans order) (by norm_num)
    (by intro i _; exact_mod_cast (by omega : i + 1 ≠ 0))
  simpa [List.map_map, self_lift_half_x] using raw

omit [CharZero F] in
theorem half_x_power_sum_of_equiv (a b a' b' q : F)
    (e : (shortCurve a b).Point ≃+ (shortCurve a' b').Point)
    (xScale : ∀ P, Point.xCoord (e P) = q * Point.xCoord P)
    (P : (shortCurve a b).Point) (d power : Nat) :
    (∑ i : Fin d, Point.xCoord (halfPoint (e P) d i) ^ power) =
      q ^ power * ∑ i : Fin d, Point.xCoord (halfPoint P d i) ^ power := by
  calc
    _ = ∑ i : Fin d, (q * Point.xCoord (halfPoint P d i)) ^ power := by
      apply Finset.sum_congr rfl
      intro i _
      rw [halfPoint, ← map_nsmul, xScale]
      rfl
    _ = _ := by simp only [mul_pow, Finset.mul_sum]

theorem actual_velu_coefficients_of_scaled_equiv
    (a b a' b' q : F)
    [(shortCurve a b).IsElliptic] [(shortCurve a' b').IsElliptic]
    (aScale : a' = q ^ 2 * a) (bScale : b' = q ^ 3 * b)
    (e : (shortCurve a b).Point ≃+ (shortCurve a' b').Point)
    (xScale : ∀ P, Point.xCoord (e P) = q * Point.xCoord P)
    (P : (shortCurve a b).Point) (d : Nat) (order : addOrderOf P = 2 * d + 1) :
    letI := cyclicFintype (selfLift a b P) d
      (((selfLift a b).addOrderOf_eq P).trans order)
    letI := cyclicFintype (selfLift a' b' (e P)) d
      (((selfLift a' b').addOrderOf_eq (e P)).trans ((e.addOrderOf_eq P).trans order))
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples (selfLift a b P))
    let V := veluCurve (shortCurve a' b') (AddSubgroup.zmultiples (selfLift a' b' (e P)))
    V.a₄ = q ^ 2 * W.a₄ ∧ V.a₆ = q ^ 3 * W.a₆ := by
  letI := cyclicFintype (selfLift a b P) d
      (((selfLift a b).addOrderOf_eq P).trans order)
  letI := cyclicFintype (selfLift a' b' (e P)) d
      (((selfLift a' b').addOrderOf_eq (e P)).trans ((e.addOrderOf_eq P).trans order))
  have original := actual_velu_half_sums a b P d order
  have scaled := actual_velu_half_sums a' b' (e P) d ((e.addOrderOf_eq P).trans order)
  dsimp only at original scaled ⊢
  have second := half_x_power_sum_of_equiv a b a' b' q e xScale P d 2
  have third := half_x_power_sum_of_equiv a b a' b' q e xScale P d 3
  have first : (∑ i : Fin d, Point.xCoord (halfPoint (e P) d i)) =
      q * ∑ i : Fin d, Point.xCoord (halfPoint P d i) := by
    simpa only [pow_one] using half_x_power_sum_of_equiv a b a' b' q e xScale P d 1
  constructor
  · rw [scaled.1, original.1, second, aScale]
    ring
  · rw [scaled.2, original.2, third, first, aScale, bScale]
    ring

theorem actual_velu_coefficients_scale (a b : F) [(shortCurve a b).IsElliptic]
    (u : Fˣ) (P : (shortCurve a b).Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1) :
    letI := scaled_is_elliptic a b u
    let e := pointScale a b u
    letI := cyclicFintype (selfLift a b P) d
      (((selfLift a b).addOrderOf_eq P).trans order)
    letI := cyclicFintype (selfLift ((u : F) ^ 4 * a) ((u : F) ^ 6 * b) (e P)) d
      (((selfLift _ _).addOrderOf_eq (e P)).trans ((e.addOrderOf_eq P).trans order))
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples (selfLift a b P))
    let V := veluCurve (shortCurve ((u : F) ^ 4 * a) ((u : F) ^ 6 * b))
      (AddSubgroup.zmultiples (selfLift ((u : F) ^ 4 * a) ((u : F) ^ 6 * b) (e P)))
    V.a₄ = (u : F) ^ 4 * W.a₄ ∧ V.a₆ = (u : F) ^ 6 * W.a₆ := by
  letI := scaled_is_elliptic a b u
  have result := actual_velu_coefficients_of_scaled_equiv
    a b ((u : F) ^ 4 * a) ((u : F) ^ 6 * b) ((u : F) ^ 2)
    (by ring) (by ring) (pointScale a b u) (point_scale_x a b u) P d order
  dsimp only at result ⊢
  simpa only [← pow_mul, Nat.reduceMul] using result

theorem actual_canonical_velu_coefficients (a b : F) [(shortCurve a b).IsElliptic]
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) (d : Nat) (order : addOrderOf P = 2 * d + 1) :
    letI := canonical_is_elliptic a b smooth bNonzero u root
    let e := canonicalPointScale a b smooth bNonzero u root
    letI := cyclicFintype (selfLift a b P) d
      (((selfLift a b).addOrderOf_eq P).trans order)
    letI := cyclicFintype (selfLift (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b)) (e P)) d
      (((selfLift _ _).addOrderOf_eq (e P)).trans ((e.addOrderOf_eq P).trans order))
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples (selfLift a b P))
    let V := veluCurve
      (shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b)))
      (AddSubgroup.zmultiples (selfLift (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b)) (e P)))
    V.a₄ = coordinateScale a b ^ 2 * W.a₄ ∧
      V.a₆ = coordinateScale a b ^ 3 * W.a₆ := by
  letI := canonical_is_elliptic a b smooth bNonzero u root
  exact actual_velu_coefficients_of_scaled_equiv
    a b (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b)) (coordinateScale a b)
    (canonical_a_is_scaled a b smooth bNonzero)
    (canonical_b_is_scaled a b smooth bNonzero)
    (canonicalPointScale a b smooth bNonzero u root)
    (canonical_point_x_rational a b smooth bNonzero u root) P d order

end Cryptopals.SEAVeluScaleCovariance59
