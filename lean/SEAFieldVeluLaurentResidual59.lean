import SEAVeluLaurentPairDifferential
import SEAVeluGenericActualLift

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The actual cyclic Vélu quotient's Laurent differential residual is
exactly the source finite-parameter residual multiplied by the rational
Jacobian of its x-map. This remains valid at finite precision. -/
namespace Cryptopals.SEAFieldVeluLaurentResidual59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluGenericFunctionFieldLift SEAVeluGenericActualLift
open SEAVeluLaurentPairDifferential
open WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

omit [DecidableEq F] in
theorem actual_source_x_ne_constant
    (a b u : F) (d : Nat) (twoNonzero : (2 : F) ≠ 0) :
    sourceX a b (2 * d + 1) (by omega) ≠ HahnSeries.C u := by
  intro heq
  have ht := source_x_transcendental a b (2 * d + 1) twoNonzero (by omega)
  have hzero := (transcendental_iff.mp ht)
    (Polynomial.X - Polynomial.C u)
    (by simp [heq, LaurentSeries.algebraMap_apply])
  exact (Polynomial.X_sub_C_ne_zero u) hzero

theorem actual_velu_laurent_differential_residual
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let u : Fin d → LaurentSeries F := fun i =>
      algebraMap F (LaurentSeries F)
        (Point.xCoord (halfPoint point d i))
    let g : Fin d → LaurentSeries F := fun i =>
      2 * (3 * (u i) ^ 2 + HahnSeries.C a)
    let h : Fin d → LaurentSeries F := fun i =>
      4 * ((u i) ^ 3 + HahnSeries.C a * u i + HahnSeries.C b)
    letI := cyclicFintype point d order
    let φ := sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
    LaurentSeries.derivative F
        (φ (veluX (shortCurve a b) (AddSubgroup.zmultiples point))) -
        2 * φ (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      (LaurentSeries.derivative F X - 2 * Y) *
        (1 - ∑ i : Fin d,
          (g i / (X - u i) ^ 2 + 2 * h i / (X - u i) ^ 3)) := by
  dsimp only
  let X := sourceX a b (2 * d + 1) (by omega)
  let Y := sourceY a b (2 * d + 1) (by omega)
  let u : Fin d → LaurentSeries F := fun i =>
    algebraMap F (LaurentSeries F)
      (Point.xCoord (halfPoint point d i))
  let g : Fin d → LaurentSeries F := fun i =>
    2 * (3 * (u i) ^ 2 + HahnSeries.C a)
  let h : Fin d → LaurentSeries F := fun i =>
    4 * ((u i) ^ 3 + HahnSeries.C a * u i + HahnSeries.C b)
  letI := cyclicFintype point d order
  have hc (c : F) :
      LaurentSeries.derivative F
        (algebraMap F (LaurentSeries F) c) = 0 := by
    simpa only [LaurentSeries.algebraMap_apply] using
      derivative_constant c
  have hu (i : Fin d) : LaurentSeries.derivative F (u i) = 0 :=
    hc _
  have hg (i : Fin d) : LaurentSeries.derivative F (g i) = 0 := by
    have heq : g i = HahnSeries.C
        (2 * (3 * (Point.xCoord (halfPoint point d i)) ^ 2 + a)) := by
      simp only [g, u, LaurentSeries.algebraMap_apply,
        map_mul, map_add, map_pow, map_ofNat]
    rw [heq]
    exact derivative_constant _
  have hh (i : Fin d) : LaurentSeries.derivative F (h i) = 0 := by
    have heq : h i = HahnSeries.C
        (4 * ((Point.xCoord (halfPoint point d i)) ^ 3 +
          a * Point.xCoord (halfPoint point d i) + b)) := by
      simp only [h, u, LaurentSeries.algebraMap_apply,
        map_mul, map_add, map_pow, map_ofNat]
    rw [heq]
    exact derivative_constant _
  have hdistinct (i : Fin d) : X ≠ u i := by
    simpa only [X, u, LaurentSeries.algebraMap_apply] using
      (actual_source_x_ne_constant a b
        (Point.xCoord (halfPoint point d i)) d twoNonzero)
  have hpair := finite_pair_differential_residual
    d X Y u g h hu hg hh hdistinct
  dsimp only at hpair
  have hx := actual_velu_x_laurent_rational_sum
    a b point d order twoNonzero
  have hy := actual_velu_y_laurent_rational_sum
    a b point d order twoNonzero
  dsimp only at hx hy
  have hx' : sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
      (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      X + ∑ i : Fin d,
        (g i / (X - u i) + h i / (X - u i) ^ 2) := by
    rw [hx]
    simp only [X, u, g, h, LaurentSeries.algebraMap_apply]
  have hy' : sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
      (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      Y + ∑ i : Fin d,
        Y * (-g i / (X - u i) ^ 2 -
          2 * h i / (X - u i) ^ 3) := by
    rw [hy]
    congr 1
    apply Finset.sum_congr rfl
    intro i _
    dsimp only [X, Y, u, g, h]
    simp only [LaurentSeries.algebraMap_apply]
    ring
  rw [hx', hy']
  exact hpair

end Cryptopals.SEAFieldVeluLaurentResidual59
