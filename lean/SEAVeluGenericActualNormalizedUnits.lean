import SEAVeluGenericActualLocalX
import SEAVeluGenericActualYSum
import SEAElkiesActualVeluXLow
import SEAElkiesActualYLow
import SEAElkiesActualYUnit
import SEAVeluNormalizeY
import SEAElkiesEvenLaurentSeries

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! Normalize the genuine extension-field cyclic Vélu coordinates at the
invariant Laurent parameter. The pole-cleared x/y units both start with
`1 + O(z^4)`, without assuming a proposed quotient curve. -/
namespace Cryptopals.SEAVeluGenericActualNormalizedUnits

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluGenericFunctionFieldLift SEAVeluGenericActualLift
open SEAVeluGenericActualLocalX SEAVeluGenericActualYSum
open SEAElkiesActualWpUnit SEAElkiesEvenLaurentSeries
open SEAElkiesEvenParameter SEAElkiesActualVeluXLow
open SEAElkiesActualYLow SEAElkiesActualYUnit
open SEAElkiesInvariantCurveEquation SEAVeluNormalizeY
open SEAVeluPairLocalExpansion WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

theorem actual_velu_y_positive_correction_explicit_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (limit : Nat) (positive : 1 ≤ limit) :
    letI := cyclicFintype point d order
    sourceFunctionFieldLift a b limit twoNonzero positive
        (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      sourceY a b limit positive + HahnSeries.single 1 1 *
        (actualKernelYUnitCorrectionAtLimit a b point d limit positive : LaurentSeries F) := by
  have hV := actual_kernel_y_correction_explicit_at_limit a b point d limit positive
  dsimp only at hV
  have h := actual_velu_y_laurent_rational_sum_at_limit
    a b point d order twoNonzero limit positive
  dsimp only at h
  simp only [LaurentSeries.algebraMap_apply] at h
  rw [hV] at h
  exact h

theorem actual_velu_y_positive_correction_explicit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0) :
    letI := cyclicFintype point d order
    sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
        (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      sourceY a b (2 * d + 1) (by omega) + HahnSeries.single 1 1 *
        (actualKernelYUnitCorrection a b point d : LaurentSeries F) := by
  exact actual_velu_y_positive_correction_explicit_at_limit a b point d order twoNonzero
    (2 * d + 1) (by omega)

theorem actual_velu_normalized_units_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (limit : Nat) (positive : 1 ≤ limit) :
    letI := cyclicFintype point d order
    let U := actualWpUnit a b limit positive
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let C := invariantYUnit a b limit positive
    let V := actualKernelYUnitCorrectionAtLimit a b point d limit positive
    ∃ A B : PowerSeries F,
      A = evenSubstitution (normalizedVeluX a b U roots) ∧
      B = C - PowerSeries.X ^ 4 * V ∧
      (∀ n : Nat, n < 4 → PowerSeries.coeff n A = if n = 0 then 1 else 0) ∧
      (∀ n : Nat, n < 4 → PowerSeries.coeff n B = if n = 0 then 1 else 0) ∧
      (HahnSeries.single 2 1 : LaurentSeries F) *
        sourceFunctionFieldLift a b limit twoNonzero positive
          (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
        (A : LaurentSeries F) ∧
      (HahnSeries.single 3 1 : LaurentSeries F) *
        sourceFunctionFieldLift a b limit twoNonzero positive
          (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
        -(B : LaurentSeries F) := by
  haveI : Fintype (AddSubgroup.zmultiples point) :=
    cyclicFintype point d order
  let U := actualWpUnit a b limit positive
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  let Q := normalizedVeluX a b U roots
  let A := evenSubstitution Q
  let C := invariantYUnit a b limit positive
  have hQ0 : PowerSeries.coeff 0 Q = 1 := by
    have h0 := SEAVeluXLeading.normalized_velu_x_low
      a b U roots 0 (by omega)
    rw [h0]
    simpa [Q, U, PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b limit positive
  have hQ1 : PowerSeries.coeff 1 Q = 0 := by
    have h1 := SEAVeluXLeading.normalized_velu_x_low
      a b U roots 1 (by omega)
    rw [h1]
    exact SEAElkiesLowOrder.actual_wp_unit_first_zero
      a b limit positive
  have hA : ∀ n : Nat, n < 4 →
      PowerSeries.coeff n A = if n = 0 then 1 else 0 := by
    intro n hn
    interval_cases n
    · simpa [A, Q, even_substitution_coefficient, U] using hQ0
    · simp [A, even_substitution_coefficient]
    · simpa [A, Q, even_substitution_coefficient, U] using hQ1
    · simp [A, even_substitution_coefficient]
  have hC : ∀ n : Nat, n < 4 →
      PowerSeries.coeff n C = if n = 0 then 1 else 0 := by
    intro n hn
    by_cases hzero : n = 0
    · subst n
      simpa [C] using invariant_y_unit_constant a b limit positive
    · rw [ite_eq_right hzero]
      exact invariant_y_unit_low_zero a b limit n
        positive (by omega) hn
  have hx := actual_velu_x_normalized_local_series_at_limit
    a b point d order twoNonzero limit positive
  dsimp only at hx
  have hxA : (HahnSeries.single 2 1 : LaurentSeries F) *
      sourceFunctionFieldLift a b limit twoNonzero positive
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      (A : LaurentSeries F) := by
    simpa only [A, Q, U, roots, evenLaurent_coe_powerSeries] using hx
  let V := actualKernelYUnitCorrectionAtLimit a b point d limit positive
  have hy := actual_velu_y_positive_correction_explicit_at_limit
    a b point d order twoNonzero limit positive
  refine ⟨A, C - PowerSeries.X ^ 4 * V, rfl, rfl, hA,
    corrected_unit_low C V hC, hxA, ?_⟩
  rw [hy]
  change (HahnSeries.single 3 1 : LaurentSeries F) *
      (-(HahnSeries.single (-3) 1 * (C : LaurentSeries F)) +
        HahnSeries.single 1 1 * (V : LaurentSeries F)) =
      -((C - PowerSeries.X ^ 4 * V : PowerSeries F) : LaurentSeries F)
  exact normalize_positive_correction C V

theorem actual_velu_normalized_units
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0) :
    letI := cyclicFintype point d order
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let C := invariantYUnit a b (2 * d + 1) (by omega)
    let V := actualKernelYUnitCorrection a b point d
    ∃ A B : PowerSeries F,
      A = evenSubstitution (normalizedVeluX a b U roots) ∧
      B = C - PowerSeries.X ^ 4 * V ∧
      (∀ n : Nat, n < 4 → PowerSeries.coeff n A = if n = 0 then 1 else 0) ∧
      (∀ n : Nat, n < 4 → PowerSeries.coeff n B = if n = 0 then 1 else 0) ∧
      (HahnSeries.single 2 1 : LaurentSeries F) *
        sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
          (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
        (A : LaurentSeries F) ∧
      (HahnSeries.single 3 1 : LaurentSeries F) *
        sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
          (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
        -(B : LaurentSeries F) := by
  exact actual_velu_normalized_units_at_limit a b point d order twoNonzero
    (2 * d + 1) (by omega)

end Cryptopals.SEAVeluGenericActualNormalizedUnits
