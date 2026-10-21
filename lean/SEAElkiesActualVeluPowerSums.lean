import SEAElkiesActualVeluLocalCells

set_option autoImplicit false

/-! The first two regular coefficients of the genuine cyclic Vélu x-pullback
are the classical finite kernel power sums. -/
namespace Cryptopals.SEAElkiesActualVeluPowerSums

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualQuotientCells SEAElkiesActualVeluLocalCells
open SEAElkiesActualWpUnit SEAElkiesLowOrder SEAVeluPairLocalExpansion
open WeierstrassCurve.Affine

theorem actual_quotient_second_power_sum
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    actualQuotientCoefficients p d characteristic a b point order 1 =
      PowerSeries.coeff 2 U + 6 * (roots.map (· ^ 2)).sum +
        2 * a * (d : ZMod p) := by
  dsimp only
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots : List (ZMod p) := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  have hzero : PowerSeries.coeff 0 U = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b (2 * d + 1) (by omega)
  have hfirst : PowerSeries.coeff 1 U = 0 :=
    actual_wp_unit_first_zero a b (2 * d + 1) (by omega)
  have hcell := actual_quotient_cell_eq_local
    p d characteristic a b point order 1
  dsimp only at hcell
  have hsum := normalized_velu_second_power_sum
    a b U hzero hfirst roots
  have hlength : roots.length = d := by simp [roots]
  rw [hlength] at hsum
  exact hcell.trans hsum

theorem actual_quotient_third_power_sum
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    actualQuotientCoefficients p d characteristic a b point order 2 =
      PowerSeries.coeff 3 U + 10 * (roots.map (· ^ 3)).sum +
        6 * a * roots.sum + 4 * b * (d : ZMod p) := by
  dsimp only
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots : List (ZMod p) := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  have hzero : PowerSeries.coeff 0 U = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b (2 * d + 1) (by omega)
  have hfirst : PowerSeries.coeff 1 U = 0 :=
    actual_wp_unit_first_zero a b (2 * d + 1) (by omega)
  have hcell := actual_quotient_cell_eq_local
    p d characteristic a b point order 2
  dsimp only at hcell
  have hsum := normalized_velu_third_power_sum
    a b U hzero hfirst roots
  have hlength : roots.length = d := by simp [roots]
  rw [hlength] at hsum
  exact hcell.trans hsum

end Cryptopals.SEAElkiesActualVeluPowerSums
