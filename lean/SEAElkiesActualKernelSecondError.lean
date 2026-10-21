import SEAElkiesActualKernelQuotient
import SEAElkiesZHighOrderDerivative

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The second-logarithmic-derivative discrepancy begins at
`z^(2d-1)`, as required by the finite source prefix. -/
namespace Cryptopals.SEAElkiesActualKernelSecondError

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift
open SEAElkiesActualKernelQuotient SEAElkiesZHighOrderDerivative

theorem actual_kernel_second_chain_error_high_order
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let K := Polynomial.aeval (sourceX p d a b) kernel
    ∃ V : PowerSeries (ZMod p),
      LaurentSeries.derivative (ZMod p)
          ((LaurentSeries.derivative (ZMod p) K -
              2 * sourceY p d a b *
                Polynomial.aeval (sourceX p d a b) kernel.derivative) / K) =
        HahnSeries.single (((2 * d : ℕ) : ℤ) - 1) 1 *
          (V : LaurentSeries (ZMod p)) := by
  dsimp only
  obtain ⟨U, hU⟩ := actual_kernel_chain_quotient_high_order
    p d degree bound a b point
  refine ⟨PowerSeries.C (((2 * d : ℕ) : ZMod p)) * U +
      PowerSeries.X * PowerSeries.derivative U, ?_⟩
  rw [hU]
  have hpow : (HahnSeries.single 2 (1 : ZMod p) :
      LaurentSeries (ZMod p)) ^ d =
      HahnSeries.single ((2 * d : ℕ) : ℤ) 1 := by
    simp [HahnSeries.single_pow, Nat.cast_mul, mul_comm]
  rw [hpow, derivative_monomial_power_series]
  simp only [Int.cast_natCast]

theorem actual_kernel_second_chain_even_prefix_zero
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (k : ℕ) (within : k < d) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let K := Polynomial.aeval (sourceX p d a b) kernel
    (LaurentSeries.derivative (ZMod p)
        ((LaurentSeries.derivative (ZMod p) K -
            2 * sourceY p d a b *
              Polynomial.aeval (sourceX p d a b) kernel.derivative) / K)).coeff
      ((2 * k : ℕ) : ℤ) = 0 := by
  dsimp only
  obtain ⟨V, hV⟩ := actual_kernel_second_chain_error_high_order
    p d degree bound a b point
  rw [hV, HahnSeries.coeff_single_mul]
  have hneg : ((2 * k : ℕ) : ℤ) - (((2 * d : ℕ) : ℤ) - 1) < 0 := by
    omega
  rw [PowerSeries.coeff_coe]
  simp only [hneg, ↓reduceIte, mul_zero]

theorem actual_kernel_second_log_even_prefix_eq
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (k : ℕ) (within : k < d) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let K := Polynomial.aeval (sourceX p d a b) kernel
    (LaurentSeries.derivative (ZMod p)
      (LaurentSeries.derivative (ZMod p) K / K)).coeff
        ((2 * k : ℕ) : ℤ) =
    (LaurentSeries.derivative (ZMod p)
      ((2 * sourceY p d a b *
        Polynomial.aeval (sourceX p d a b) kernel.derivative) / K)).coeff
        ((2 * k : ℕ) : ℤ) := by
  dsimp only
  have hzero := actual_kernel_second_chain_even_prefix_zero
    p d degree bound a b point k within
  dsimp only at hzero
  rw [sub_div, map_sub, HahnSeries.coeff_sub] at hzero
  exact sub_eq_zero.mp hzero

end Cryptopals.SEAElkiesActualKernelSecondError
