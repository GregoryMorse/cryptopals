import SEAVeluScaleCovariance59
import SEAFieldHostKernel59

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! Complete host reconstruction after the actual canonical-model
transport. The target and kernel coordinate sum are proved scaled Velu
data, and the resulting polynomial is the transported actual kernel. -/
namespace Cryptopals.SEACanonicalKernelRecovery59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAEtaCanonicalModel59 SEACanonicalCurveTransport59 SEAVeluScaleCovariance59
open SEAFieldHostKernel59 SEAElkiesKernelIdentification
open WeierstrassCurve.Affine

variable {F : Type*} [Field F] [CharZero F] [DecidableEq F]

theorem canonical_host_kernel_eq (a b : F) [(shortCurve a b).IsElliptic]
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) (d : Nat) (positive : 0 < d)
    (order : addOrderOf P = 2 * d + 1) :
    letI := cyclicFintype (selfLift a b P) d (((selfLift a b).addOrderOf_eq P).trans order)
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples (selfLift a b P))
    hostKernel d (2 * d + 1)
      (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))
      (coordinateScale a b ^ 2 * W.a₄) (coordinateScale a b ^ 3 * W.a₆)
      (coordinateScale a b * ∑ i : Fin d, Point.xCoord (halfPoint P d i)) =
      cyclicKernel Point.xCoord (canonicalPointScale a b smooth bNonzero u root P) d := by
  letI := canonical_is_elliptic a b smooth bNonzero u root
  let a' := canonicalA (jInvariant a b)
  let b' := canonicalB (jInvariant a b)
  let e := canonicalPointScale a b smooth bNonzero u root
  let P' := selfLift a' b' (e P)
  have targetOrder : addOrderOf P' = 2 * d + 1 :=
    ((selfLift a' b').addOrderOf_eq (e P)).trans ((e.addOrderOf_eq P).trans order)
  letI := cyclicFintype (selfLift a b P) d (((selfLift a b).addOrderOf_eq P).trans order)
  letI := cyclicFintype P' d targetOrder
  have target := actual_canonical_velu_coefficients a b smooth bNonzero u root P d order
  have recovered := host_kernel_eq_actual d positive (by norm_num : (2 : F) ≠ 0)
    (fun n hn _ => Nat.cast_ne_zero.mpr (by omega)) a' b' P' targetOrder
  dsimp only at target recovered ⊢
  have first : (∑ i : Fin d, Point.xCoord (halfPoint P' d i)) =
      coordinateScale a b * ∑ i : Fin d, Point.xCoord (halfPoint P d i) := by
    simp only [P', self_lift_half_x]
    exact canonical_half_x_sum a b smooth bNonzero u root P d
  rw [target.1, target.2, first] at recovered
  simpa only [P', e, self_lift_kernel] using recovered

theorem canonical_host_kernel_root_iff (a b : F) [(shortCurve a b).IsElliptic]
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Fˣ) (root : (u : F) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) (d : Nat) (positive : 0 < d)
    (order : addOrderOf P = 2 * d + 1)
    (Q : (shortCurve (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))).Point)
    (nonzero : Q ≠ 0) :
    letI := canonical_is_elliptic a b smooth bNonzero u root
    letI := cyclicFintype (selfLift a b P) d (((selfLift a b).addOrderOf_eq P).trans order)
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples (selfLift a b P))
    (hostKernel d (2 * d + 1)
      (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))
      (coordinateScale a b ^ 2 * W.a₄) (coordinateScale a b ^ 3 * W.a₆)
      (coordinateScale a b * ∑ i : Fin d, Point.xCoord (halfPoint P d i))).eval
        (Point.xCoord Q) = 0 ↔
      Q ∈ AddSubgroup.zmultiples (canonicalPointScale a b smooth bNonzero u root P) := by
  letI := canonical_is_elliptic a b smooth bNonzero u root
  dsimp only
  rw [canonical_host_kernel_eq a b smooth bNonzero u root P d positive order]
  exact cyclic_kernel_root_iff _ d
    ((canonical_point_order a b smooth bNonzero u root P).trans order)
    Point.xCoord Point.xCoord_neg (abscissa_fibers _ _) Q nonzero

theorem canonical_host_kernel_divides
    {K : Type} [Field K] [CharZero K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (smooth : cubicDiscriminant a b ≠ 0) (bNonzero : b ≠ 0)
    (u : Kˣ) (root : (u : K) ^ 2 = coordinateScale a b)
    (P : (shortCurve a b).Point) (d : Nat) (positive : 0 < d)
    (order : addOrderOf P = 2 * d + 1) :
    letI := cyclicFintype (selfLift a b P) d (((selfLift a b).addOrderOf_eq P).trans order)
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples (selfLift a b P))
    hostKernel d (2 * d + 1)
      (canonicalA (jInvariant a b)) (canonicalB (jInvariant a b))
      (coordinateScale a b ^ 2 * W.a₄) (coordinateScale a b ^ 3 * W.a₆)
      (coordinateScale a b * ∑ i : Fin d, Point.xCoord (halfPoint P d i)) ∣
      (SchoofTorsionRing.shortCurve (canonicalA (jInvariant a b))
        (canonicalB (jInvariant a b))).preΨ ((2 * d + 1 : Nat) : Int) := by
  letI := canonical_is_elliptic a b smooth bNonzero u root
  dsimp only
  rw [canonical_host_kernel_eq a b smooth bNonzero u root P d positive order]
  exact cyclic_kernel_divides_psi _ _ _ d
    ((canonical_point_order a b smooth bNonzero u root P).trans order)

end Cryptopals.SEACanonicalKernelRecovery59
