import SEAVeluGenericActualShort
import SEAVeluGenericActualXYCells
import SEAVeluTargetCoeffFromXY

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! Vélu's *actual* quotient curve over a general field is the classical
short Weierstrass curve computed from the complete odd cyclic kernel's
x-coordinate power sums. This closes the extension-field identity needed
for accepted SEA kernels. -/
namespace Cryptopals.SEAVeluGenericActualTargetCurve

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluGenericActualShort SEAVeluGenericActualXYCells
open SEAVeluGenericSourceLow SEAVeluTargetCoeffFromXY
open SEAElkiesActualWpUnit SEAElkiesEvenParameter
open SEAVeluPairLocalExpansion WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

theorem actual_velu_curve_coefficients_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d limit : Nat) (long : 6 < limit)
    (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < limit, ((i + 1 : Nat) : F) ≠ 0) :
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let t : F := 6 * (roots.map (· ^ 2)).sum +
      2 * a * (d : F)
    let w : F := 10 * (roots.map (· ^ 3)).sum +
      6 * a * roots.sum + 4 * b * (d : F)
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    W.a₄ = a - 5 * t ∧ W.a₆ = b - 7 * w := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  let U := actualWpUnit a b limit (by omega)
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  let t : F := 6 * (roots.map (· ^ 2)).sum + 2 * a * (d : F)
  let w : F := 10 * (roots.map (· ^ 3)).sum +
    6 * a * roots.sum + 4 * b * (d : F)
  obtain ⟨A, B, hAeq, hBeq, hA, hB, _, heq⟩ :=
    actual_velu_normalized_equation_at_limit a b point d order twoNonzero limit (by omega)
  obtain ⟨h1, h2, h3⟩ :=
    actual_velu_curve_is_short_at_limit a b point d order twoNonzero limit (by omega)
  have hshort : B ^ 2 = A ^ 3 +
      PowerSeries.C W.a₄ * (PowerSeries.X ^ 4 * A) +
        PowerSeries.C W.a₆ * PowerSeries.X ^ 6 := by
    simp only [h1, h2, h3, map_zero, zero_mul, sub_zero,
      add_zero, mul_one] at heq
    simpa only using heq
  have hxy := actual_velu_xy_four_six_at_limit
    a b d limit long twoNonzero denominators point
  dsimp only at hxy
  have hd4 : PowerSeries.coeff 4 B = -PowerSeries.coeff 4 A := by
    rw [hAeq, hBeq]
    exact hxy.1
  have hd6 : PowerSeries.coeff 6 B =
      -(2 * PowerSeries.coeff 6 A) := by
    rw [hAeq, hBeq]
    exact hxy.2
  obtain ⟨ht4, ht6⟩ :=
    target_coefficients_of_normalized_xy A B hA hB hd4 hd6
      W.a₄ W.a₆ hshort
  have hu0 : PowerSeries.coeff 0 U = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b limit (by omega)
  have hu1 : PowerSeries.coeff 1 U = 0 :=
    SEAElkiesLowOrder.actual_wp_unit_first_zero a b limit
      (by omega)
  have hsecond := normalized_velu_second_power_sum a b U hu0 hu1 roots
  have hthird := normalized_velu_third_power_sum a b U hu0 hu1 roots
  have hlength : roots.length = d := by simp [roots]
  rw [hlength] at hsecond hthird
  have ha4 : PowerSeries.coeff 4 A = PowerSeries.coeff 2 U + t := by
    rw [hAeq]
    simpa [even_substitution_coefficient, t, add_assoc] using hsecond
  have ha6 : PowerSeries.coeff 6 A = PowerSeries.coeff 3 U + w := by
    rw [hAeq]
    simpa [even_substitution_coefficient, w, add_assoc] using hthird
  have hs2 := source_second_coefficient_at_limit
    a b limit long twoNonzero denominators
  have hs3 := source_third_coefficient_at_limit
    a b limit long twoNonzero denominators
  constructor
  · rw [ht4, ha4]
    linear_combination -hs2
  · rw [ht6, ha6]
    linear_combination -hs3

/-- Actual Vélu quotient equality, with no rationality requirement on the
cyclic generator. -/
theorem actual_velu_curve_coefficients
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (degree : 2 < d)
    (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0) :
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let t : F := 6 * (roots.map (· ^ 2)).sum +
      2 * a * (d : F)
    let w : F := 10 * (roots.map (· ^ 3)).sum +
      6 * a * roots.sum + 4 * b * (d : F)
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    W.a₄ = a - 5 * t ∧ W.a₆ = b - 7 * w := by
  exact actual_velu_curve_coefficients_at_limit a b point d (2 * d + 1)
    (by omega) order twoNonzero denominators

theorem actual_velu_curve_eq_root_sum_target_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d limit : Nat) (long : 6 < limit)
    (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < limit, ((i + 1 : Nat) : F) ≠ 0) :
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let t : F := 6 * (roots.map (· ^ 2)).sum +
      2 * a * (d : F)
    let w : F := 10 * (roots.map (· ^ 3)).sum +
      6 * a * roots.sum + 4 * b * (d : F)
    letI := cyclicFintype point d order
    veluCurve (shortCurve a b) (AddSubgroup.zmultiples point) =
      shortCurve (a - 5 * t) (b - 7 * w) := by
  obtain ⟨h1, h2, h3⟩ :=
    actual_velu_curve_is_short_at_limit a b point d order twoNonzero limit (by omega)
  obtain ⟨h4, h6⟩ := actual_velu_curve_coefficients_at_limit
    a b point d limit long order twoNonzero denominators
  exact WeierstrassCurve.ext
    (by simpa only [shortCurve] using h1)
    (by simpa only [shortCurve] using h2)
    (by simpa only [shortCurve] using h3)
    (by simpa only [shortCurve] using h4)
    (by simpa only [shortCurve] using h6)

theorem actual_velu_curve_eq_root_sum_target
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (degree : 2 < d)
    (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0) :
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let t : F := 6 * (roots.map (· ^ 2)).sum +
      2 * a * (d : F)
    let w : F := 10 * (roots.map (· ^ 3)).sum +
      6 * a * roots.sum + 4 * b * (d : F)
    letI := cyclicFintype point d order
    veluCurve (shortCurve a b) (AddSubgroup.zmultiples point) =
      shortCurve (a - 5 * t) (b - 7 * w) := by
  exact actual_velu_curve_eq_root_sum_target_at_limit a b point d (2 * d + 1)
    (by omega) order twoNonzero denominators

end Cryptopals.SEAVeluGenericActualTargetCurve
