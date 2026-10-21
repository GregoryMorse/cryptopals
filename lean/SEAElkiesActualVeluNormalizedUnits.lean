import SEAElkiesActualVeluLocalNormalized
import SEAElkiesActualVeluYNormalized
import SEAElkiesEvenLaurentSeries
import SEAElkiesActualVeluXLow
import SEAElkiesActualYLow
import SEAElkiesActualYUnit
import SEAVeluNormalizeY

set_option autoImplicit false
-- The cyclic subgroup needs a local `Fintype` for the actual Vélu sums.
set_option linter.style.haveILetI false

/-! The actual cyclic Vélu coordinates have regular normalized power-series
units `z² x` and `-z³ y`, both beginning `1 + O(z⁴)`. -/
namespace Cryptopals.SEAElkiesActualVeluNormalizedUnits

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualWpUnit
open SEAElkiesActualVeluLocalNormalized SEAElkiesActualVeluYNormalized
open SEAElkiesEvenLaurentSeries SEAElkiesEvenParameter
open SEAElkiesActualVeluXLow SEAElkiesActualYLow SEAElkiesActualYUnit
open SEAElkiesInvariantCurveEquation SEAVeluNormalizeY
open SEAVeluPairLocalExpansion WeierstrassCurve.Affine

theorem actual_velu_normalized_units
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let C := invariantYUnit a b (2 * d + 1) (by omega)
    let V := SEAElkiesActualVeluYExplicitSum.actualKernelYUnitCorrection
      p d a b point
    ∃ A B : PowerSeries (ZMod p),
      A = evenSubstitution (normalizedVeluX a b U roots) ∧
      B = C - PowerSeries.X ^ 4 * V ∧
      (∀ n : ℕ, n < 4 → PowerSeries.coeff n A = if n = 0 then 1 else 0) ∧
      (∀ n : ℕ, n < 4 → PowerSeries.coeff n B = if n = 0 then 1 else 0) ∧
      (HahnSeries.single 2 1 : LaurentSeries (ZMod p)) *
        sourceFunctionFieldLift p d characteristic a b
          (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
        (A : LaurentSeries (ZMod p)) ∧
      (HahnSeries.single 3 1 : LaurentSeries (ZMod p)) *
        sourceFunctionFieldLift p d characteristic a b
          (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
        -(B : LaurentSeries (ZMod p)) := by
  haveI : Fintype (AddSubgroup.zmultiples point) :=
    cyclicFintype point d order
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  let Q := normalizedVeluX a b U roots
  let A := evenSubstitution Q
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  have hQ := actual_normalized_velu_x_low a b d roots
  dsimp only at hQ
  obtain ⟨hQ0, hQ1⟩ := hQ
  have hA : ∀ n : ℕ, n < 4 →
      PowerSeries.coeff n A = if n = 0 then 1 else 0 := by
    intro n hn
    interval_cases n
    · simpa [A, Q, even_substitution_coefficient, U] using hQ0
    · simp [A, even_substitution_coefficient]
    · simpa [A, Q, even_substitution_coefficient, U] using hQ1
    · simp [A, even_substitution_coefficient]
  have hC : ∀ n : ℕ, n < 4 →
      PowerSeries.coeff n C = if n = 0 then 1 else 0 := by
    intro n hn
    by_cases hzero : n = 0
    · subst n
      simpa [C] using invariant_y_unit_constant a b (2 * d + 1) (by omega)
    · rw [ite_eq_right hzero]
      exact invariant_y_unit_low_zero a b (2 * d + 1) n
        (by omega) (by omega) hn
  have hx := actual_velu_x_normalized_local_series
    p d characteristic a b point order
  dsimp only at hx
  have hxA : (HahnSeries.single 2 1 : LaurentSeries (ZMod p)) *
      sourceFunctionFieldLift p d characteristic a b
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      (A : LaurentSeries (ZMod p)) := by
    simpa only [A, Q, U, roots, evenLaurent_coe_powerSeries] using hx
  let V := SEAElkiesActualVeluYExplicitSum.actualKernelYUnitCorrection
    p d a b point
  have hy := actual_velu_y_positive_correction_explicit
    p d characteristic a b point order
  refine ⟨A, C - PowerSeries.X ^ 4 * V, rfl, rfl, hA,
    corrected_unit_low C V hC, hxA, ?_⟩
  rw [hy]
  change (HahnSeries.single 3 1 : LaurentSeries (ZMod p)) *
      (-(HahnSeries.single (-3) 1 * (C : LaurentSeries (ZMod p))) +
        HahnSeries.single 1 1 * (V : LaurentSeries (ZMod p))) =
      -((C - PowerSeries.X ^ 4 * V : PowerSeries (ZMod p)) :
        LaurentSeries (ZMod p))
  exact normalize_positive_correction C V

end Cryptopals.SEAElkiesActualVeluNormalizedUnits
