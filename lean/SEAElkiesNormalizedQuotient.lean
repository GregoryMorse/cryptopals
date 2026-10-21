import SEAElkiesKernelIdentification
import SEAElkiesQuotient

/-! Accepted whole x-kernels, their actual quotient isogenies, and the
constant in the normalized Velu pullback. No modular-function identity or
derivative target-coefficient formula is assumed proved by this module.
-/
namespace Cryptopals.SEAElkiesNormalizedQuotient

open Polynomial WeierstrassCurve WeierstrassCurve.Affine TauCeti
open QuadraticTwistCount SEAElkiesCyclicKernel SEAElkiesKernelIdentification
open scoped WeierstrassCurve

variable {K : Type*} [Field K] [DecidableEq K]

theorem checked_kernel_base_change (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (d : Nat) (order : addOrderOf point = 2*d+1)
    (kernel : K[X]) (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint point d i)) = 0) :
    kernel = cyclicKernel Point.xCoord (Point.equivBaseChangeSelf (shortCurve a b) point) d := by
  rw [transport_cyclic_kernel (Point.equivBaseChangeSelf (shortCurve a b))
    Point.xCoord Point.xCoord (Point.xCoord_equivBaseChangeSelf (shortCurve a b))]
  exact checked_kernel_eq a b point d order kernel monic degree closure

theorem checked_quotient_exists (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (d : Nat) (order : addOrderOf point = 2*d+1)
    (kernel : K[X]) (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint point d i)) = 0) :
    ∃ V : WeierstrassCurve K, V.IsElliptic ∧
      ∃ phi : Isogeny (shortCurve a b) V.toAffine,
        phi.degree = 2*d+1 ∧
        phi.ker = AddSubgroup.zmultiples (Point.equivBaseChangeSelf (shortCurve a b) point) ∧
        Algebra.IsSeparable phi.fieldPullback.fieldRange (shortCurve a b).FunctionField ∧
        ∀ Q : (shortCurve a b).Point, Q ≠ 0 →
          (kernel.eval (Point.xCoord Q) = 0 ↔
            Point.equivBaseChangeSelf (shortCurve a b) Q ∈ phi.ker) := by
  let e := Point.equivBaseChangeSelf (shortCurve a b)
  obtain ⟨V, smooth, phi, quotientDegree, exactKernel, separable, _, _⟩ :=
    SEAElkiesQuotient.cyclic_quotient (shortCurve a b) (e point) (2*d+1) (by omega)
      ((e.addOrderOf_eq point).trans order)
  refine ⟨V, smooth, phi, quotientDegree, exactKernel, separable, ?_⟩
  intro Q nonzero
  rw [exactKernel, transport_cyclic_membership e point Q]
  exact checked_kernel_roots a b point d order kernel monic degree closure Q nonzero

theorem accepted_kernel_quotient [IsAlgClosed K] (a b : K)
    [(shortCurve a b).IsElliptic] (d : Nat) (positive : 0 < d)
    (prime : Nat.Prime (2*d+1)) (kernel : K[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (annihilation : ∀ P : (shortCurve a b).Point, P ≠ 0 →
      kernel.eval (Point.xCoord P) = 0 → (2*d+1) • P = 0)
    (closure : ∀ P : (shortCurve a b).Point, P ≠ 0 →
      kernel.eval (Point.xCoord P) = 0 →
      ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint P d i)) = 0) :
    ∃ V : WeierstrassCurve K, V.IsElliptic ∧
      ∃ phi : Isogeny (shortCurve a b) V.toAffine,
        phi.degree = 2*d+1 ∧
        Algebra.IsSeparable phi.fieldPullback.fieldRange (shortCurve a b).FunctionField ∧
        ∀ Q : (shortCurve a b).Point, Q ≠ 0 →
          (kernel.eval (Point.xCoord Q) = 0 ↔
            Point.equivBaseChangeSelf (shortCurve a b) Q ∈ phi.ker) := by
  obtain ⟨P, nonzero, root, order⟩ := root_supplies_exact_point a b (2*d+1) prime kernel
    (by omega) annihilation
  obtain ⟨V, smooth, phi, quotientDegree, _, separable, roots⟩ := checked_quotient_exists
    a b P d order kernel monic degree (closure P nonzero root)
  exact ⟨V, smooth, phi, quotientDegree, separable, roots⟩

theorem checked_velu_constant (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (d : Nat) (positive : 0 < d)
    (order : addOrderOf point = 2*d+1)
    (kernel : K[X]) (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint point d i)) = 0) :
    let e := Point.equivBaseChangeSelf (shortCurve a b)
    letI := cyclicFintype (e point) d ((e.addOrderOf_eq point).trans order)
    (∑ Q : AddSubgroup.zmultiples (e point),
      Point.xCoord (Q : ((shortCurve a b)⁄K).toAffine.Point)) = -2 * kernel.coeff (d-1) := by
  let e := Point.equivBaseChangeSelf (shortCurve a b)
  rw [checked_kernel_base_change a b point d order kernel monic degree closure]
  exact all_points_sum_is_twice_coefficient (e point) d ((e.addOrderOf_eq point).trans order)
    positive Point.xCoord Point.xCoord_zero Point.xCoord_neg

theorem checked_velu_pullback (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (d : Nat) (positive : 0 < d)
    (order : addOrderOf point = 2*d+1)
    (kernel : K[X]) (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint point d i)) = 0) :
    let W := shortCurve a b
    let e := Point.equivBaseChangeSelf W
    letI := cyclicFintype (e point) d ((e.addOrderOf_eq point).trans order)
    (veluIsogeny W (AddSubgroup.zmultiples (e point))).fieldPullback
        (veluCurve W (AddSubgroup.zmultiples (e point))).toAffine.genericX =
      (∑ Q : AddSubgroup.zmultiples (e point), translation W Q W.genericX) +
        algebraMap K W.FunctionField (2 * kernel.coeff (d-1)) := by
  dsimp only
  let W := shortCurve a b
  let e := Point.equivBaseChangeSelf W
  let _ := cyclicFintype (e point) d ((e.addOrderOf_eq point).trans order)
  rw [fieldPullback_veluIsogeny_genericX, veluX_def]
  have constant := checked_velu_constant a b point d positive order kernel monic degree closure
  dsimp only at constant
  rw [Subsingleton.elim (Fintype.ofFinite (AddSubgroup.zmultiples (e point)))
    (cyclicFintype (e point) d ((e.addOrderOf_eq point).trans order))]
  rw [constant]
  simp only [neg_mul, map_neg, sub_neg_eq_add]

end Cryptopals.SEAElkiesNormalizedQuotient
