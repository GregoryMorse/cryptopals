import SEAElkiesActualSourceYCells
import SEAElkiesActualVeluYExplicitSum
import SEAElkiesActualWpUnit
import SEAVeluPairLocalExpansion
import SEAElkiesEvenParameter

set_option autoImplicit false

/-! The true normalized cyclic Vélu ordinate has precisely the fourth
and sixth cells required by its normalized abscissa and invariant
differential. -/
namespace Cryptopals.SEAElkiesActualVeluXYCells

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualWpUnit SEAElkiesLowOrder
open SEAElkiesInvariantCurveEquation SEAElkiesEvenParameter
open SEAElkiesActualSourceYCells SEAElkiesActualVeluYExplicitSum
open SEAVeluPairLocalExpansion WeierstrassCurve.Affine

theorem actual_velu_xy_four_six
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p)
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let A := evenSubstitution (normalizedVeluX a b U roots)
    let C₀ := invariantYUnit a b (2 * d + 1) (by omega)
    let V := actualKernelYUnitCorrection p d a b point
    let B := C₀ - PowerSeries.X ^ 4 * V
    PowerSeries.coeff 4 B = -PowerSeries.coeff 4 A ∧
      PowerSeries.coeff 6 B =
        -(2 * PowerSeries.coeff 6 A) := by
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots : List (ZMod p) := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  let A := evenSubstitution (normalizedVeluX a b U roots)
  let C₀ := invariantYUnit a b (2 * d + 1) (by omega)
  let V := actualKernelYUnitCorrection p d a b point
  let B := C₀ - PowerSeries.X ^ 4 * V
  let u : Fin d → ZMod p := fun i => Point.xCoord (halfPoint point d i)
  have hu0 : PowerSeries.coeff 0 U = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b (2 * d + 1) (by omega)
  have hu1 : PowerSeries.coeff 1 U = 0 :=
    actual_wp_unit_first_zero a b (2 * d + 1) (by omega)
  have hlist (f : ZMod p → ZMod p) :
      (roots.map f).sum = ∑ i : Fin d, f (u i) := by
    simp [roots, u]
  have hq2 := normalized_velu_second a b U hu0 hu1 roots
  rw [hlist] at hq2
  have hq3 := normalized_velu_third a b U hu0 hu1 roots
  rw [hlist] at hq3
  have hc := actual_source_y_four_six p d degree bound a b
  dsimp only at hc
  obtain ⟨hc4, hc6⟩ := hc
  have hv := actual_kernel_y_correction_first_cells p d a b point
  dsimp only at hv
  obtain ⟨hv0, hv2⟩ := hv
  have ha4 : PowerSeries.coeff 4 A =
      PowerSeries.coeff 2 (normalizedVeluX a b U roots) := by
    simp [A, even_substitution_coefficient]
  have ha6 : PowerSeries.coeff 6 A =
      PowerSeries.coeff 3 (normalizedVeluX a b U roots) := by
    simp [A, even_substitution_coefficient]
  have hb4 : PowerSeries.coeff 4 B =
      PowerSeries.coeff 4 C₀ - PowerSeries.coeff 0 V := by
    simp [B, PowerSeries.coeff_X_pow_mul']
  have hb6 : PowerSeries.coeff 6 B =
      PowerSeries.coeff 6 C₀ - PowerSeries.coeff 2 V := by
    simp [B, PowerSeries.coeff_X_pow_mul']
  have hv2sum :
      (∑ i : Fin d,
        (2 * (2 * (3 * (u i) ^ 2 + a)) * (u i) +
          8 * ((u i) ^ 3 + a * (u i) + b))) =
        2 * ∑ i : Fin d,
          (10 * (u i) ^ 3 + 6 * a * (u i) + 4 * b) := by
    rw [Finset.mul_sum]
    apply Finset.sum_congr rfl
    intro i _
    ring
  constructor
  · rw [hb4, hc4, hv0, ha4, hq2]
    ring
  · rw [hb6, hc6, hv2, ha6, hq3]
    rw [hv2sum]
    ring

end Cryptopals.SEAElkiesActualVeluXYCells
