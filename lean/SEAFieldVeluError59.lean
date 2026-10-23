import SEAFieldVeluResidualOrder59
import SEAElkiesLaurentVeluResidual
import SEAElkiesVeluPair
import SEAElkiesVeluWeightOrder

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The actual geometric quotient equals the second logarithmic kernel
expression up to its explicit finite-parameter error. Each error weight
is regular with positive order, so no retained even host cell changes. -/
namespace Cryptopals.SEAFieldVeluError59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluGenericFunctionFieldLift
open SEAFieldVeluLaurentResidual59
open SEAElkiesLaurentVeluResidual SEAElkiesVeluPair
open SEAElkiesActualYResidual
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAElkiesActualYUnit SEAElkiesVeluWeightOrder
open SEAElkiesActualZDifferentialPrefix WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

omit [DecidableEq F] in
theorem actual_source_y_residual_relation
    (d : Nat)
    (a b : F) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let D := LaurentSeries.derivative F
    2 * Y * (D Y - (3 * X ^ 2 + HahnSeries.C a)) =
      (3 * X ^ 2 + HahnSeries.C a) * (D X - 2 * Y) := by
  dsimp only
  have curve : (sourceY a b (2 * d + 1) (by omega)) ^ 2 =
      (sourceX a b (2 * d + 1) (by omega)) ^ 3 + HahnSeries.C a * sourceX a b (2 * d + 1) (by omega) +
        HahnSeries.C b := by
    simpa only [sourceX, sourceY] using
      (generic_z_coordinates_on_curve a b (2 * d + 1) (by omega))
  exact short_curve_derivative_residual_relation a b
    (sourceX a b (2 * d + 1) (by omega)) (sourceY a b (2 * d + 1) (by omega)) curve

omit [DecidableEq F] in
theorem actual_source_y_ne_zero
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) :
    sourceY a b (2 * d + 1) (by omega) ≠ 0 := by
  intro hy
  let P : Polynomial F :=
    Polynomial.X ^ 3 + Polynomial.C a * Polynomial.X + Polynomial.C b
  have hP : P ≠ 0 := by
    intro hp
    have hc := congrArg (fun Q : Polynomial F => Q.coeff 3) hp
    simp [P] at hc
  have curve : (sourceY a b (2 * d + 1) (by omega)) ^ 2 =
      (sourceX a b (2 * d + 1) (by omega)) ^ 3 + HahnSeries.C a * sourceX a b (2 * d + 1) (by omega) +
        HahnSeries.C b := by
    simpa only [sourceX, sourceY] using
      (generic_z_coordinates_on_curve a b (2 * d + 1) (by omega))
  have hEval : Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) P = 0 := by
    simp only [P, map_add, map_mul, map_pow, Polynomial.aeval_X,
      Polynomial.aeval_C, LaurentSeries.algebraMap_apply]
    change (sourceX a b (2 * d + 1) (by omega)) ^ 3 +
      HahnSeries.C a * sourceX a b (2 * d + 1) (by omega) + HahnSeries.C b = 0
    rw [← curve, hy]
    simp
  exact hP ((transcendental_iff.mp
    (source_x_transcendental a b (2 * d + 1) twoNonzero (by omega))) P hEval)


theorem pair_error_from_x_residual
    {F : Type*} [Field F] (X Y u A RX RY : F)
    (y_nonzero : Y ≠ 0) (distinct : X ≠ u)
    (relation : 2 * Y * RY = A * RX) :
    2 * RY / (X - u) - 2 * Y * RX / (X - u) ^ 2 =
      RX * (A / (Y * (X - u)) - 2 * Y / (X - u) ^ 2) := by
  have hsub : X - u ≠ 0 := sub_ne_zero.mpr distinct
  field_simp
  linear_combination (X - u) * relation



theorem actual_pair_error_from_x_residual
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b u : F) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let D := LaurentSeries.derivative F
    let A := 3 * X ^ 2 + HahnSeries.C a
    2 * (D Y - A) / (X - HahnSeries.C u) -
        2 * Y * (D X - 2 * Y) / (X - HahnSeries.C u) ^ 2 =
      (D X - 2 * Y) *
        (A / (Y * (X - HahnSeries.C u)) -
          2 * Y / (X - HahnSeries.C u) ^ 2) := by
  dsimp only
  exact pair_error_from_x_residual
    (sourceX a b (2 * d + 1) (by omega)) (sourceY a b (2 * d + 1) (by omega)) (HahnSeries.C u)
    (3 * (sourceX a b (2 * d + 1) (by omega)) ^ 2 + HahnSeries.C a)
    (LaurentSeries.derivative F (sourceX a b (2 * d + 1) (by omega)) -
      2 * sourceY a b (2 * d + 1) (by omega))
    (LaurentSeries.derivative F (sourceY a b (2 * d + 1) (by omega)) -
      (3 * (sourceX a b (2 * d + 1) (by omega)) ^ 2 + HahnSeries.C a))
    (actual_source_y_ne_zero
      d twoNonzero a b)
    (actual_source_x_ne_constant a b u d twoNonzero)
    (actual_source_y_residual_relation d a b)

theorem actual_kernel_rational_derivative_residual
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let u : Fin d → F := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    let D := LaurentSeries.derivative F
    D (∑ i : Fin d, 2 * Y / (X - HahnSeries.C (u i))) =
      (∑ i : Fin d,
        ((6 * X ^ 2 + 2 * HahnSeries.C a) /
            (X - HahnSeries.C (u i)) -
          4 * (X ^ 3 + HahnSeries.C a * X + HahnSeries.C b) /
            (X - HahnSeries.C (u i)) ^ 2)) +
      ∑ i : Fin d,
        (2 * (D Y - (3 * X ^ 2 + HahnSeries.C a)) /
            (X - HahnSeries.C (u i)) -
          2 * Y * (D X - 2 * Y) /
            (X - HahnSeries.C (u i)) ^ 2) := by
  dsimp only
  have curve : (sourceY a b (2 * d + 1) (by omega)) ^ 2 =
      (sourceX a b (2 * d + 1) (by omega)) ^ 3 + HahnSeries.C a * sourceX a b (2 * d + 1) (by omega) +
        HahnSeries.C b := by
    simpa only [sourceX, sourceY] using
      (generic_z_coordinates_on_curve a b (2 * d + 1) (by omega))
  exact laurent_kernel_derivative_residual a b
    (sourceX a b (2 * d + 1) (by omega)) (sourceY a b (2 * d + 1) (by omega)) d
    (fun i => WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i))
    curve (fun i => actual_source_x_ne_constant a b _ d twoNonzero)


theorem actual_velu_x_laurent_error_form
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
    let U : Fin d → LaurentSeries F := fun i => HahnSeries.C (u i)
    let D := LaurentSeries.derivative F
    let E : Fin d → LaurentSeries F := fun i =>
      2 * (D Y - (3 * X ^ 2 + HahnSeries.C a)) / (X - U i) -
        2 * Y * (D X - 2 * Y) / (X - U i) ^ 2
    letI := cyclicFintype point d order
    sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      ((2 * d + 1 : ℕ) : LaurentSeries F) * X -
        2 * (∑ i : Fin d, U i) -
        D (∑ i : Fin d, 2 * Y / (X - U i)) +
        ∑ i : Fin d, E i := by
  dsimp only
  let _ := cyclicFintype point d order
  let X := sourceX a b (2 * d + 1) (by omega)
  let Y := sourceY a b (2 * d + 1) (by omega)
  let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
  let U : Fin d → LaurentSeries F := fun i => HahnSeries.C (u i)
  let D : LaurentSeries F → LaurentSeries F :=
    LaurentSeries.derivative F
  let E : Fin d → LaurentSeries F := fun i =>
    2 * (D Y - (3 * X ^ 2 + HahnSeries.C a)) / (X - U i) -
      2 * Y * (D X - 2 * Y) / (X - U i) ^ 2
  let L : Fin d → LaurentSeries F := fun i =>
    (6 * X ^ 2 + 2 * HahnSeries.C a) / (X - U i) -
      4 * (X ^ 3 + HahnSeries.C a * X + HahnSeries.C b) /
        (X - U i) ^ 2
  have hdistinct : ∀ i, X ≠ U i := by
    intro i
    exact actual_source_x_ne_constant a b _ d twoNonzero
  have hlift := SEAVeluGenericActualLift.actual_velu_x_laurent_rational_sum
    a b point d order twoNonzero
  have hlog := rational_kernel_sum_log_form
    (HahnSeries.C a : LaurentSeries F) (HahnSeries.C b)
    X d U hdistinct
  have hres := actual_kernel_rational_derivative_residual
    d twoNonzero a b point
  dsimp only at hlift hlog hres
  calc
    sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      X + ∑ i : Fin d,
        (2 * (3 * (U i) ^ 2 + HahnSeries.C a) / (X - U i) +
          4 * ((U i) ^ 3 + HahnSeries.C a * U i + HahnSeries.C b) /
            (X - U i) ^ 2) := by
      simpa only [X, Y, u, U, LaurentSeries.algebraMap_apply] using hlift
    _ = ((2 * d + 1 : ℕ) : LaurentSeries F) * X -
          2 * (∑ i : Fin d, U i) - ∑ i : Fin d, L i := by
      simpa only [L] using hlog
    _ = ((2 * d + 1 : ℕ) : LaurentSeries F) * X -
          2 * (∑ i : Fin d, U i) -
          D (∑ i : Fin d, 2 * Y / (X - U i)) +
          ∑ i : Fin d, E i := by
      change D (∑ i : Fin d, 2 * Y / (X - U i)) =
        (∑ i : Fin d, L i) + (∑ i : Fin d, E i) at hres
      rw [hres]
      ring


theorem actual_velu_x_single_residual_form
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
    let U : Fin d → LaurentSeries F := fun i => HahnSeries.C (u i)
    let D := LaurentSeries.derivative F
    let A := 3 * X ^ 2 + HahnSeries.C a
    let W : Fin d → LaurentSeries F := fun i =>
      A / (Y * (X - U i)) - 2 * Y / (X - U i) ^ 2
    letI := cyclicFintype point d order
    sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      ((2 * d + 1 : ℕ) : LaurentSeries F) * X -
        2 * (∑ i : Fin d, U i) -
        D (∑ i : Fin d, 2 * Y / (X - U i)) +
        (D X - 2 * Y) * ∑ i : Fin d, W i := by
  dsimp only
  let _ := cyclicFintype point d order
  let X := sourceX a b (2 * d + 1) (by omega)
  let Y := sourceY a b (2 * d + 1) (by omega)
  let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
  let U : Fin d → LaurentSeries F := fun i => HahnSeries.C (u i)
  let D : LaurentSeries F → LaurentSeries F :=
    LaurentSeries.derivative F
  let A := 3 * X ^ 2 + HahnSeries.C a
  let E : Fin d → LaurentSeries F := fun i =>
    2 * (D Y - A) / (X - U i) -
      2 * Y * (D X - 2 * Y) / (X - U i) ^ 2
  let W : Fin d → LaurentSeries F := fun i =>
    A / (Y * (X - U i)) - 2 * Y / (X - U i) ^ 2
  have herror : (∑ i : Fin d, E i) =
      (D X - 2 * Y) * ∑ i : Fin d, W i := by
    calc
      (∑ i : Fin d, E i) =
          ∑ i : Fin d, (D X - 2 * Y) * W i := by
        apply Finset.sum_congr rfl
        intro i _
        exact actual_pair_error_from_x_residual d twoNonzero a b (u i)
      _ = _ := by rw [Finset.mul_sum]
  have hbase := actual_velu_x_laurent_error_form
    d twoNonzero a b point order
  dsimp only at hbase
  change sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
      (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
    ((2 * d + 1 : ℕ) : LaurentSeries F) * X -
      2 * (∑ i : Fin d, U i) -
      D (∑ i : Fin d, 2 * Y / (X - U i)) +
      ∑ i : Fin d, E i at hbase
  rw [herror] at hbase
  exact hbase


omit [DecidableEq F] in
theorem actual_pair_weight_regular
    (d : Nat) (a b u : F) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    ∃ V : PowerSeries F,
      (3 * X ^ 2 + HahnSeries.C a) /
          (Y * (X - HahnSeries.C u)) -
        2 * Y / (X - HahnSeries.C u) ^ 2 =
          HahnSeries.single 1 1 * (V : LaurentSeries F) := by
  dsimp only
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  have hB : PowerSeries.constantCoeff B ≠ 0 := by
    rw [invariant_x_unit_constant]
    exact one_ne_zero
  have hC : PowerSeries.constantCoeff C ≠ 0 := by
    rw [invariant_y_unit_constant]
    exact one_ne_zero
  have h := normalized_weight_regular a u B C hB hC
  dsimp only at h
  have hz2 :
      (HahnSeries.single 1 (1 : F) : LaurentSeries F)⁻¹ ^ 2 =
        HahnSeries.single (-2) 1 := by
    simp [HahnSeries.inv_single, HahnSeries.single_pow]
  have hz3 :
      (HahnSeries.single 1 (1 : F) : LaurentSeries F)⁻¹ ^ 3 =
        HahnSeries.single (-3) 1 := by
    simp [HahnSeries.inv_single, HahnSeries.single_pow]
  rw [hz2, hz3] at h
  simpa only [B, C, sourceX, sourceY] using h


theorem actual_kernel_weight_regular
    (d : Nat)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let u : Fin d → F := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    ∃ V : PowerSeries F,
      (∑ i : Fin d,
        ((3 * X ^ 2 + HahnSeries.C a) /
            (Y * (X - HahnSeries.C (u i))) -
          2 * Y / (X - HahnSeries.C (u i)) ^ 2)) =
        HahnSeries.single 1 1 * (V : LaurentSeries F) := by
  dsimp only
  let u : Fin d → F := fun i =>
    WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
  classical
  choose V hV using (fun i : Fin d => actual_pair_weight_regular d a b (u i))
  refine ⟨∑ i : Fin d, V i, ?_⟩
  calc
    (∑ i : Fin d,
      ((3 * (sourceX a b (2 * d + 1) (by omega)) ^ 2 + HahnSeries.C a) /
          (sourceY a b (2 * d + 1) (by omega) * (sourceX a b (2 * d + 1) (by omega) - HahnSeries.C (u i))) -
        2 * sourceY a b (2 * d + 1) (by omega) /
          (sourceX a b (2 * d + 1) (by omega) - HahnSeries.C (u i)) ^ 2)) =
        ∑ i : Fin d,
          HahnSeries.single 1 1 * (V i : LaurentSeries F) := by
      apply Finset.sum_congr rfl
      intro i _
      exact hV i
    _ = HahnSeries.single 1 1 *
        (∑ i : Fin d, (V i : LaurentSeries F)) := by
      rw [Finset.mul_sum]
    _ = HahnSeries.single 1 1 *
        ((∑ i : Fin d, V i : PowerSeries F) :
          LaurentSeries F) := by
      simp only [map_sum]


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
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let u : Fin d → F := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    ∃ V : PowerSeries F,
      (LaurentSeries.derivative F X - 2 * Y) *
          (∑ i : Fin d,
            ((3 * X ^ 2 + HahnSeries.C a) /
                (Y * (X - HahnSeries.C (u i))) -
              2 * Y / (X - HahnSeries.C (u i)) ^ 2)) =
        HahnSeries.single (((2 * d : ℕ) : ℤ) - 1) 1 *
          (V : LaurentSeries F) := by
  dsimp only
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  let R : PowerSeries F :=
    PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C
  have hdiv := SEAFieldVeluResidualOrder59.actual_source_residual_divisible d twoNonzero denominators a b
  dsimp only at hdiv
  change (PowerSeries.X : PowerSeries F) ^ (2 * d + 1) ∣ R at hdiv
  obtain ⟨T, hT⟩ := hdiv
  obtain ⟨U, hU⟩ := actual_kernel_weight_regular d a b point
  dsimp only at hU
  have hres := normalized_residual B C
  change LaurentSeries.derivative F (sourceX a b (2 * d + 1) (by omega)) -
      2 * sourceY a b (2 * d + 1) (by omega) =
        HahnSeries.single (-3) 1 * (R : LaurentSeries F) at hres
  refine ⟨T * U, ?_⟩
  rw [hres, hU, hT]
  exact residual_weight_product_high_order d T U

theorem actual_velu_error_even_prefix_zero
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (k : ℕ) (within : k < d) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let u : Fin d → F := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    ((LaurentSeries.derivative F X - 2 * Y) *
        (∑ i : Fin d,
          ((3 * X ^ 2 + HahnSeries.C a) /
              (Y * (X - HahnSeries.C (u i))) -
            2 * Y / (X - HahnSeries.C (u i)) ^ 2))).coeff
          ((2 * k : ℕ) : ℤ) = 0 := by
  dsimp only
  obtain ⟨V, hV⟩ := actual_velu_error_high_order
    d twoNonzero denominators a b point
  dsimp only at hV
  rw [hV, HahnSeries.coeff_single_mul, PowerSeries.coeff_coe]
  have hneg : ((2 * k : ℕ) : ℤ) - (((2 * d : ℕ) : ℤ) - 1) < 0 := by omega
  simp only [hneg, ↓reduceIte, mul_zero]

end Cryptopals.SEAFieldVeluError59
