import SEAElkiesActualQuotientCells
import SEAElkiesCanonicalConstant

set_option autoImplicit false

/-! The actual cyclic Vélu quotient has no constant x-coordinate term in
the source invariant parameter. This is the host target's normalization. -/
namespace Cryptopals.SEAElkiesActualQuotientConstant

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualQuotientCells SEAElkiesActualVeluHostCells
open SEAElkiesActualSourceCells SEAElkiesActualFunctionFieldLift
open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesLowOrder
open SEAElkiesCanonicalConstant SEAElkiesDerivativePrefix
open WeierstrassCurve.Affine

theorem actual_quotient_constant_zero
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    actualQuotientCoefficients p d (by omega) a b point order 0 = 0 := by
  let _ := cyclicFintype point d order
  have h := actual_velu_x_host_even_cell
    p d degree bound a b point order 0 degree
  dsimp only at h
  have hsource : (sourceX p d a b).coeff 0 = 0 := by
    rw [show (0 : ℤ) = ((2 * 0 : ℕ) : ℤ) by norm_num,
      source_x_even_cell p d (by omega) a b 0]
    change PowerSeries.coeff 1 (actualWpUnit a b (2 * d + 1) (by omega)) = 0
    exact actual_wp_unit_first_zero a b (2 * d + 1) (by omega)
  have hconstant := cyclic_log_derivative_constant p d a b point degree
    (actualSourceCoefficients a b (2 * d + 1) (by omega))
  have hsum :
      ((2 : LaurentSeries (ZMod p)) *
        (∑ i : Fin d, HahnSeries.C (Point.xCoord (halfPoint point d i)))).coeff
          0 = (2 : ZMod p) *
            (∑ i : Fin d, Point.xCoord (halfPoint point d i)) := by
    change (HahnSeries.C (2 : ZMod p) *
      (∑ i : Fin d, HahnSeries.C (Point.xCoord (halfPoint point d i)) :
        LaurentSeries (ZMod p))).coeff 0 = _
    rw [HahnSeries.C_mul_eq_smul, HahnSeries.coeff_smul,
      HahnSeries.coeff_sum]
    simp [HahnSeries.C_apply]
  have hscale :
      (((2 * d + 1 : ℕ) : LaurentSeries (ZMod p)) *
        sourceX p d a b).coeff 0 = 0 := by
    change (HahnSeries.C (((2 * d + 1 : ℕ) : ZMod p)) *
      sourceX p d a b).coeff 0 = 0
    rw [HahnSeries.C_mul_eq_smul, HahnSeries.coeff_smul, hsource, smul_zero]
  unfold actualQuotientCoefficients
  change _ = 0
  simp only [Nat.mul_zero, Nat.cast_zero] at h
  conv at h => rhs; lhs; rw [HahnSeries.coeff_sub, hscale, hsum]
  rw [hconstant] at h
  exact h.trans (by
    simp only [zero_sub, mul_neg, sub_neg_eq_add]
    exact neg_add_cancel _)

end Cryptopals.SEAElkiesActualQuotientConstant
