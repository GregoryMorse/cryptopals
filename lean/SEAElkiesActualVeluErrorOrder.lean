import SEAElkiesActualVeluWeightSum
import SEAElkiesActualZDifferentialPrefix
import SEAElkiesActualVeluSingleError

set_option autoImplicit false

/-! The actual Vélu quotient's finite-parameter discrepancy starts at
`z^(2d-1)` and therefore misses every retained even coefficient. -/
namespace Cryptopals.SEAElkiesActualVeluErrorOrder

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualZDifferentialPrefix
open SEAElkiesActualVeluWeightSum
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open WeierstrassCurve.Affine

theorem residual_weight_product_high_order
    {F : Type*} [Field F] (d : ℕ) (T U : PowerSeries F) :
    (HahnSeries.single (-3) 1 *
        (((PowerSeries.X : PowerSeries F) ^ (2 * d + 1) * T :
          PowerSeries F) : LaurentSeries F)) *
        (HahnSeries.single 1 1 * (U : LaurentSeries F)) =
      HahnSeries.single (((2 * d : ℕ) : ℤ) - 1) 1 *
        ((T * U : PowerSeries F) : LaurentSeries F) := by
  simp only [PowerSeries.coe_mul, PowerSeries.coe_pow,
    PowerSeries.coe_X]
  have hmono :
      (HahnSeries.single (-3) (1 : F) : LaurentSeries F) *
          HahnSeries.single 1 1 ^ (2 * d + 1) *
          HahnSeries.single 1 1 =
        HahnSeries.single (((2 * d : ℕ) : ℤ) - 1) 1 := by
    simp only [HahnSeries.single_pow, HahnSeries.single_mul_single,
      one_pow, mul_one, nsmul_eq_mul]
    have hidx : (-3 : ℤ) + ((2 * d + 1 : ℕ) : ℤ) + 1 =
        ((2 * d : ℕ) : ℤ) - 1 := by omega
    rw [hidx]
  calc
    (HahnSeries.single (-3) (1 : F) *
        (HahnSeries.single 1 1 ^ (2 * d + 1) *
          (T : LaurentSeries F))) *
        (HahnSeries.single 1 1 * (U : LaurentSeries F)) =
      (HahnSeries.single (-3) (1 : F) *
          HahnSeries.single 1 1 ^ (2 * d + 1) *
          HahnSeries.single 1 1) *
        ((T : LaurentSeries F) * (U : LaurentSeries F)) := by ring
    _ = _ := by rw [hmono]

theorem actual_velu_error_high_order
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let u : Fin d → ZMod p := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    ∃ V : PowerSeries (ZMod p),
      (LaurentSeries.derivative (ZMod p) X - 2 * Y) *
          (∑ i : Fin d,
            ((3 * X ^ 2 + HahnSeries.C a) /
                (Y * (X - HahnSeries.C (u i))) -
              2 * Y / (X - HahnSeries.C (u i)) ^ 2)) =
        HahnSeries.single (((2 * d : ℕ) : ℤ) - 1) 1 *
          (V : LaurentSeries (ZMod p)) := by
  dsimp only
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  let R : PowerSeries (ZMod p) :=
    PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C
  have hdiv := actual_source_residual_divisible p d degree bound a b
  dsimp only at hdiv
  change (PowerSeries.X : PowerSeries (ZMod p)) ^ (2 * d + 1) ∣ R at hdiv
  obtain ⟨T, hT⟩ := hdiv
  obtain ⟨U, hU⟩ := actual_kernel_weight_regular p d a b point
  dsimp only at hU
  have hres := normalized_residual B C
  change LaurentSeries.derivative (ZMod p) (sourceX p d a b) -
      2 * sourceY p d a b =
        HahnSeries.single (-3) 1 * (R : LaurentSeries (ZMod p)) at hres
  refine ⟨T * U, ?_⟩
  rw [hres, hU, hT]
  exact residual_weight_product_high_order d T U

theorem actual_velu_error_even_prefix_zero
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (k : ℕ) (within : k < d) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let u : Fin d → ZMod p := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    ((LaurentSeries.derivative (ZMod p) X - 2 * Y) *
        (∑ i : Fin d,
          ((3 * X ^ 2 + HahnSeries.C a) /
              (Y * (X - HahnSeries.C (u i))) -
            2 * Y / (X - HahnSeries.C (u i)) ^ 2))).coeff
          ((2 * k : ℕ) : ℤ) = 0 := by
  dsimp only
  obtain ⟨V, hV⟩ := actual_velu_error_high_order
    p d degree bound a b point
  dsimp only at hV
  rw [hV, HahnSeries.coeff_single_mul, PowerSeries.coeff_coe]
  have hneg : ((2 * k : ℕ) : ℤ) - (((2 * d : ℕ) : ℤ) - 1) < 0 := by omega
  simp only [hneg, ↓reduceIte, mul_zero]

end Cryptopals.SEAElkiesActualVeluErrorOrder
