import SEAElkiesActualQuotientCells
import SEAElkiesTargetRecovery

set_option autoImplicit false

/-! Schoof's finite series extraction recovers the genuine cyclic x-kernel
from the actual Vélu quotient coefficient stream. The eta-selected host
target still needs an independent identification with this stream. -/
namespace Cryptopals.SEAElkiesActualQuotientRecovery

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualQuotientCells SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAElkiesTargetRecovery
open WeierstrassCurve.Affine

theorem actual_quotient_kernel_recovered
    (p d : ℕ) [Fact (Nat.Prime p)]
    (characteristic : 3 < p) (degree : 0 < d)
    (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let source := actualSourceCoefficients a b (2 * d + 1) (by omega)
    let target := actualQuotientCoefficients p d characteristic a b point order
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ j ≤ d,
      kernelCoefficient source
          (elkiesLogarithm (2 * d + 1) coordinateSum source target) d j =
        (cyclicKernel Point.xCoord point d).coeff j := by
  have accepted : ∀ k, 0 < k → k < d →
      (((2 * k + 1) * (2 * k + 2) : ℕ) : ZMod p) ≠ 0 := by
    intro k _ within
    have odd : ((2 * k + 1 : ℕ) : ZMod p) ≠ 0 := by
      intro hz
      have dvd : p ∣ 2 * k + 1 :=
        (ZMod.natCast_eq_zero_iff (2 * k + 1) p).mp hz
      have le : p ≤ 2 * k + 1 := Nat.le_of_dvd (by omega) dvd
      omega
    have even : ((2 * k + 2 : ℕ) : ZMod p) ≠ 0 := by
      intro hz
      have dvd : p ∣ 2 * k + 2 :=
        (ZMod.natCast_eq_zero_iff (2 * k + 2) p).mp hz
      have le : p ≤ 2 * k + 2 := Nat.le_of_dvd (by omega) dvd
      omega
    simpa only [Nat.cast_mul] using mul_ne_zero odd even
  exact actual_cyclic_kernel_recovered_of_target_coefficients
    p d characteristic (by omega) degree a b point order
    (actualSourceCoefficients a b (2 * d + 1) (by omega))
    (actualQuotientCoefficients p d characteristic a b point order)
    accepted
    (by
      intro k positive within
      exact actual_quotient_positive_target_equation
        p d degree bound a b point order k positive within)

end Cryptopals.SEAElkiesActualQuotientRecovery
