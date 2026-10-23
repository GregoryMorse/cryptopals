import SEAFieldVeluResidualOrder59
import SEAElkiesLaurentPolynomialChain
import SEAElkiesZKernelQuotient
import SEAElkiesZHighOrderDerivative

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Finite-precision logarithmic chain rules for the actual geometric
cyclic kernel over arbitrary fields. The approximate invariant parameter
need not commute exactly with differentiation: its error is explicitly
pole-cleared and shown to miss every retained even coefficient. -/
namespace Cryptopals.SEAFieldKernelResidual59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluGenericFunctionFieldLift
open SEAElkiesActualZDifferentialPrefix
open SEAElkiesZPolynomialPoleClear SEAElkiesZKernelQuotient
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAElkiesZHighOrderDerivative

variable {F : Type*} [Field F] [DecidableEq F]

theorem actual_kernel_differential_residual
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    LaurentSeries.derivative F (Polynomial.aeval X kernel) -
        2 * Y * Polynomial.aeval X kernel.derivative =
      Polynomial.aeval X kernel.derivative *
        (LaurentSeries.derivative F X - 2 * Y) := by
  dsimp only
  rw [SEAElkiesLaurentPolynomialChain.derivative_aeval]
  ring


theorem actual_kernel_differential_error_regular
    (d : Nat) (degree : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    ∃ T : PowerSeries F,
      LaurentSeries.derivative F (Polynomial.aeval X kernel) -
          2 * Y * Polynomial.aeval X kernel.derivative =
        (T : LaurentSeries F) := by
  dsimp only
  let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  let R : PowerSeries F :=
    PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C
  have hdegree : kernel.natDegree = d := cyclic_kernel_degree _ _ d
  have hderdegree : kernel.derivative.natDegree ≤ d - 1 := by
    have h := Polynomial.natDegree_derivative_le kernel
    rw [hdegree] at h
    exact h
  have hpole := polynomial_pole_clear kernel.derivative (d - 1)
    hderdegree B
  have hdiv : (PowerSeries.X : PowerSeries F) ^
      (2 * (d - 1) + 3) ∣ R := by
    have h := SEAFieldVeluResidualOrder59.actual_source_residual_divisible d twoNonzero denominators a b
    dsimp only at h
    have hindex : 2 * (d - 1) + 3 = 2 * d + 1 := by omega
    simpa only [hindex] using h
  have hregular := pole_clear_times_divisible_residual (d - 1)
    (Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel.derivative)
    (normalizedZPolynomialSeries kernel.derivative (d - 1) B)
    R hpole hdiv
  obtain ⟨T, hT⟩ := hregular
  refine ⟨T, ?_⟩
  rw [actual_kernel_differential_residual d a b point]
  have hres := normalized_residual B C
  change (LaurentSeries.derivative F (sourceX a b (2 * d + 1) (by omega)) -
    2 * sourceY a b (2 * d + 1) (by omega)) = _ at hres
  rw [hres]
  exact hT


theorem actual_z_kernel_unit_constant
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let B := invariantXUnit a b (2 * d + 1) (by omega)
    PowerSeries.constantCoeff
      (normalizedZPolynomialSeries kernel d B) = 1 := by
  dsimp only
  let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  rw [normalized_z_polynomial_constant]
  have leading : kernel.coeff d = 1 := by
    have monic := cyclic_kernel_monic
      WeierstrassCurve.Affine.Point.xCoord point d
    have degree := cyclic_kernel_degree
      WeierstrassCurve.Affine.Point.xCoord point d
    simpa only [degree] using monic.coeff_natDegree
  rw [leading, invariant_x_unit_constant a b (2 * d + 1) (by omega)]
  simp

theorem actual_z_kernel_nonzero
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel ≠ 0 := by
  dsimp only
  let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  have degree : kernel.natDegree ≤ d := by
    rw [cyclic_kernel_degree]
  have pole := polynomial_pole_clear kernel d degree B
  have constant := actual_z_kernel_unit_constant d a b point
  dsimp only at constant
  intro hz
  change Polynomial.aeval
    (HahnSeries.single (-2) 1 * (B : LaurentSeries F)) kernel = 0 at hz
  rw [hz, mul_zero] at pole
  have hS : (normalizedZPolynomialSeries kernel d B :
      LaurentSeries F) ≠ 0 := by
    intro hzero
    have hc := congrArg (fun q : LaurentSeries F => q.coeff 0) hzero
    have hc0 : PowerSeries.constantCoeff
        (normalizedZPolynomialSeries kernel d B) = 0 := by
      simpa [PowerSeries.coeff_coe,
        PowerSeries.coeff_zero_eq_constantCoeff_apply] using hc
    change PowerSeries.constantCoeff
      (normalizedZPolynomialSeries kernel d B) = 1 at constant
    rw [constant] at hc0
    exact one_ne_zero hc0
  exact hS pole.symm


theorem actual_kernel_chain_quotient_high_order
    (d : Nat) (degree : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let K := Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel
    ∃ U : PowerSeries F,
      (LaurentSeries.derivative F K -
          2 * sourceY a b (2 * d + 1) (by omega) *
            Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel.derivative) / K =
        (HahnSeries.single 2 1 : LaurentSeries F) ^ d *
          (U : LaurentSeries F) := by
  dsimp only
  let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let K := Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel
  let S := normalizedZPolynomialSeries kernel d B
  have hdegree : kernel.natDegree ≤ d := by
    rw [cyclic_kernel_degree]
  have hclear : (HahnSeries.single 2 1 : LaurentSeries F) ^ d * K =
      (S : LaurentSeries F) :=
    polynomial_pole_clear kernel d hdegree B
  have hconstant : PowerSeries.constantCoeff S = 1 :=
    actual_z_kernel_unit_constant d a b point
  have hunit : PowerSeries.constantCoeff S ≠ 0 := by
    rw [hconstant]
    exact one_ne_zero
  obtain ⟨T, hT⟩ :=
    actual_kernel_differential_error_regular d degree twoNonzero denominators a b point
  refine ⟨T * S⁻¹, ?_⟩
  rw [hT]
  exact quotient_by_pole_cleared_unit K S T d hunit hclear


theorem actual_kernel_second_chain_error_high_order
    (d : Nat) (degree : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let K := Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel
    ∃ V : PowerSeries F,
      LaurentSeries.derivative F
          ((LaurentSeries.derivative F K -
              2 * sourceY a b (2 * d + 1) (by omega) *
                Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel.derivative) / K) =
        HahnSeries.single (((2 * d : ℕ) : ℤ) - 1) 1 *
          (V : LaurentSeries F) := by
  dsimp only
  obtain ⟨U, hU⟩ := actual_kernel_chain_quotient_high_order
    d degree twoNonzero denominators a b point
  refine ⟨PowerSeries.C (((2 * d : ℕ) : F)) * U +
      PowerSeries.X * PowerSeries.derivative U, ?_⟩
  rw [hU]
  have hpow : (HahnSeries.single 2 (1 : F) :
      LaurentSeries F) ^ d =
      HahnSeries.single ((2 * d : ℕ) : ℤ) 1 := by
    simp [HahnSeries.single_pow, Nat.cast_mul, mul_comm]
  rw [hpow, derivative_monomial_power_series]
  simp only [Int.cast_natCast]

theorem actual_kernel_second_chain_even_prefix_zero
    (d : Nat) (degree : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (k : ℕ) (within : k < d) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let K := Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel
    (LaurentSeries.derivative F
        ((LaurentSeries.derivative F K -
            2 * sourceY a b (2 * d + 1) (by omega) *
              Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel.derivative) / K)).coeff
      ((2 * k : ℕ) : ℤ) = 0 := by
  dsimp only
  obtain ⟨V, hV⟩ := actual_kernel_second_chain_error_high_order
    d degree twoNonzero denominators a b point
  rw [hV, HahnSeries.coeff_single_mul]
  have hneg : ((2 * k : ℕ) : ℤ) - (((2 * d : ℕ) : ℤ) - 1) < 0 := by
    omega
  rw [PowerSeries.coeff_coe]
  simp only [hneg, ↓reduceIte, mul_zero]

theorem actual_kernel_second_log_even_prefix_eq
    (d : Nat) (degree : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (k : ℕ) (within : k < d) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let K := Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel
    (LaurentSeries.derivative F
      (LaurentSeries.derivative F K / K)).coeff
        ((2 * k : ℕ) : ℤ) =
    (LaurentSeries.derivative F
      ((2 * sourceY a b (2 * d + 1) (by omega) *
        Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel.derivative) / K)).coeff
        ((2 * k : ℕ) : ℤ) := by
  dsimp only
  have hzero := actual_kernel_second_chain_even_prefix_zero
    d degree twoNonzero denominators a b point k within
  dsimp only at hzero
  rw [sub_div, map_sub, HahnSeries.coeff_sub] at hzero
  exact sub_eq_zero.mp hzero

end Cryptopals.SEAFieldKernelResidual59
