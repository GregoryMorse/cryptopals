import SEAFieldActualKernelRecovery59
import SEAElkiesKernelIdentification

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The complete low-first host polynomial is the actual cyclic x-kernel.
Consequently its division-polynomial and subgroup closure checks follow
from geometry, rather than being additional recovery hypotheses. -/
namespace Cryptopals.SEAFieldHostKernel59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelSeriesExtraction SEAElkiesHostTargetCells
open SEAFieldActualKernelRecovery59 SEAElkiesKernelIdentification
open WeierstrassCurve.Affine

variable {F : Type*} [Field F]

noncomputable def hostKernel
    (d ell : Nat) (a b targetA targetB coordinateSum : F) : Polynomial F :=
  ∑ j ∈ Finset.range (d + 1), Polynomial.monomial j
    (kernelCoefficient (hostCurveCoefficient a b d)
      (elkiesLogarithm ell coordinateSum (hostCurveCoefficient a b d)
        (hostCurveCoefficient targetA targetB d)) d j)

theorem host_kernel_coefficient
    (d ell : Nat) (a b targetA targetB coordinateSum : F) (j : Nat) :
    (hostKernel d ell a b targetA targetB coordinateSum).coeff j =
      kernelCoefficient (hostCurveCoefficient a b d)
        (elkiesLogarithm ell coordinateSum (hostCurveCoefficient a b d)
          (hostCurveCoefficient targetA targetB d)) d j := by
  classical
  by_cases hj : j ≤ d
  · simp [hostKernel, Polynomial.coeff_monomial, show j < d + 1 by omega]
  · simp [hostKernel, Polynomial.coeff_monomial, kernelCoefficient, hj,
      show ¬ j < d + 1 by omega]

variable [DecidableEq F]

theorem host_kernel_eq_actual
    (d : Nat) (positive : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    hostKernel d (2 * d + 1) a b W.a₄ W.a₆
      (∑ i : Fin d, Point.xCoord (halfPoint point d i)) =
      cyclicKernel Point.xCoord point d := by
  letI := cyclicFintype point d order
  dsimp only
  apply Polynomial.ext
  intro j
  rw [host_kernel_coefficient]
  by_cases hj : j ≤ d
  · exact host_recovers_actual_cyclic_kernel d positive twoNonzero
      denominators a b point order j hj
  · rw [kernelCoefficient, ite_eq_right hj]
    exact (Polynomial.coeff_eq_zero_of_natDegree_lt
      (by rw [cyclic_kernel_degree]; omega)).symm

theorem host_kernel_divides_division_polynomial
    {K : Type} [Field K] [DecidableEq K]
    (d : Nat) (positive : 0 < d) (twoNonzero : (2 : K) ≠ 0)
    (denominators : ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : K) ≠ 0)
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    hostKernel d (2 * d + 1) a b W.a₄ W.a₆
      (∑ i : Fin d, Point.xCoord (halfPoint point d i)) ∣
      (SchoofTorsionRing.shortCurve a b).preΨ ((2 * d + 1 : Nat) : Int) := by
  dsimp only
  rw [host_kernel_eq_actual d positive twoNonzero denominators a b point order]
  exact cyclic_kernel_divides_psi a b point d order

theorem host_kernel_root_iff_subgroup
    (d : Nat) (positive : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (Q : (shortCurve a b).Point) (nonzero : Q ≠ 0) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    (hostKernel d (2 * d + 1) a b W.a₄ W.a₆
      (∑ i : Fin d, Point.xCoord (halfPoint point d i))).eval (Point.xCoord Q) = 0 ↔
      Q ∈ AddSubgroup.zmultiples point := by
  dsimp only
  rw [host_kernel_eq_actual d positive twoNonzero denominators a b point order]
  exact cyclic_kernel_root_iff point d order Point.xCoord Point.xCoord_neg
    (abscissa_fibers a b) Q nonzero

omit [DecidableEq F] in
theorem prime_extension_denominators (p d : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) F] (large : 2 * d + 1 < p) :
    ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : F) ≠ 0 := by
  intro n hn hd hz
  have small := SEAEtaNewton.prime_field_denominators p (2 * d + 1) large n hn hd
  apply small
  apply (algebraMap (ZMod p) F).injective
  simpa only [map_natCast, map_zero] using hz

/-- The source's characteristic guard discharges every integration and ODE
denominator even when the kernel generator lies in an extension field. -/
theorem host_kernel_eq_actual_prime_extension
    (p d : Nat) [Fact (Nat.Prime p)] [Algebra (ZMod p) F]
    (positive : 0 < d) (large : 2 * d + 1 < p)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    hostKernel d (2 * d + 1) a b W.a₄ W.a₆
      (∑ i : Fin d, Point.xCoord (halfPoint point d i)) =
      cyclicKernel Point.xCoord point d := by
  have den := prime_extension_denominators (F := F) p d large
  apply host_kernel_eq_actual d positive (den 2 (by omega) (by omega))
    den a b point order

end Cryptopals.SEAFieldHostKernel59
