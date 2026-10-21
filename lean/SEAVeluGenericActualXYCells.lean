import SEAVeluGenericSourceLow
import SEAVeluGenericActualYSum
import SEAVeluPairLocalExpansion
import SEAElkiesEvenParameter

set_option autoImplicit false

/-! The genuine extension-field cyclic quotient's normalized x and y
streams satisfy the fourth- and sixth-cell identities needed to read its
short Weierstrass coefficients. -/
namespace Cryptopals.SEAVeluGenericActualXYCells

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualWpUnit SEAElkiesLowOrder
open SEAElkiesInvariantCurveEquation SEAElkiesEvenParameter
open SEAVeluGenericSourceLow SEAVeluGenericActualYSum
open SEAVeluPairLocalExpansion WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

theorem actual_velu_xy_four_six_at_limit
    (a b : F) (d limit : Nat) (long : 6 < limit)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < limit, ((i + 1 : Nat) : F) ≠ 0)
    (point : ((shortCurve a b)⁄F).toAffine.Point) :
    let U := actualWpUnit a b limit (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let A := evenSubstitution (normalizedVeluX a b U roots)
    let C0 := invariantYUnit a b limit (by omega)
    let V := actualKernelYUnitCorrectionAtLimit a b point d limit (by omega)
    let B := C0 - PowerSeries.X ^ 4 * V
    PowerSeries.coeff 4 B = -PowerSeries.coeff 4 A ∧
      PowerSeries.coeff 6 B =
        -(2 * PowerSeries.coeff 6 A) := by
  let U := actualWpUnit a b limit (by omega)
  let roots : List F := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  let A := evenSubstitution (normalizedVeluX a b U roots)
  let C0 := invariantYUnit a b limit (by omega)
  let V := actualKernelYUnitCorrectionAtLimit a b point d limit (by omega)
  let B := C0 - PowerSeries.X ^ 4 * V
  let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
  have hu0 : PowerSeries.coeff 0 U = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b limit (by omega)
  have hu1 : PowerSeries.coeff 1 U = 0 :=
    actual_wp_unit_first_zero a b limit (by omega)
  have hlist (f : F → F) :
      (roots.map f).sum = ∑ i : Fin d, f (u i) := by
    simp [roots, u]
  have hq2 := normalized_velu_second a b U hu0 hu1 roots
  rw [hlist] at hq2
  have hq3 := normalized_velu_third a b U hu0 hu1 roots
  rw [hlist] at hq3
  have hc := source_y_four_six_at_limit a b limit long twoNonzero denominators
  dsimp only at hc
  obtain ⟨hc4, hc6⟩ := hc
  have hv := actual_kernel_y_correction_first_cells_at_limit a b point d limit (by omega)
  dsimp only at hv
  obtain ⟨hv0, hv2⟩ := hv
  have ha4 : PowerSeries.coeff 4 A =
      PowerSeries.coeff 2 (normalizedVeluX a b U roots) := by
    simp [A, even_substitution_coefficient]
  have ha6 : PowerSeries.coeff 6 A =
      PowerSeries.coeff 3 (normalizedVeluX a b U roots) := by
    simp [A, even_substitution_coefficient]
  have hb4 : PowerSeries.coeff 4 B =
      PowerSeries.coeff 4 C0 - PowerSeries.coeff 0 V := by
    simp [B, PowerSeries.coeff_X_pow_mul']
  have hb6 : PowerSeries.coeff 6 B =
      PowerSeries.coeff 6 C0 - PowerSeries.coeff 2 V := by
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

theorem actual_velu_xy_four_six
    (a b : F) (d : Nat) (degree : 2 < d)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (point : ((shortCurve a b)⁄F).toAffine.Point) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let A := evenSubstitution (normalizedVeluX a b U roots)
    let C0 := invariantYUnit a b (2 * d + 1) (by omega)
    let V := actualKernelYUnitCorrection a b point d
    let B := C0 - PowerSeries.X ^ 4 * V
    PowerSeries.coeff 4 B = -PowerSeries.coeff 4 A ∧
      PowerSeries.coeff 6 B =
        -(2 * PowerSeries.coeff 6 A) := by
  exact actual_velu_xy_four_six_at_limit a b d (2 * d + 1) (by omega)
    twoNonzero denominators point

end Cryptopals.SEAVeluGenericActualXYCells
