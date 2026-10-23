import SEAFieldHostOde59
import SEAFieldKernelResidual59
import SEAFieldKernelLog59
import SEAFieldVeluError59

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! Exact host cells of the actual geometric cyclic quotient over any
extension field. Both logarithmic-chain discrepancies are bounded before
any coefficient extraction; the positive target equation therefore has
no assumed derivative identity or proposed target. -/
namespace Cryptopals.SEAFieldVeluKernelCells59

open QuadraticTwistCount SEAElkiesCyclicKernel SEAElkiesVeluPair
open SEAVeluGenericFunctionFieldLift
open SEAFieldVeluError59 SEAFieldKernelResidual59 SEAFieldKernelLog59
open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAElkiesDerivativePrefix
open SEAElkiesEvenLaurent SEAVeluPairLocalExpansion
open WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

theorem actual_kernel_reciprocal_sum
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let P := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let u : Fin d → F := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    Polynomial.aeval X P.derivative / Polynomial.aeval X P =
      ∑ i : Fin d, (X - HahnSeries.C (u i))⁻¹ := by
  dsimp only
  let X := sourceX a b (2 * d + 1) (by omega)
  let P := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let u : Fin d → F := fun i =>
    WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
  let A := algebraMap F (LaurentSeries F)
  let U : Fin d → LaurentSeries F := fun i => A (u i)
  have hdistinct : ∀ i ∈ (Finset.univ : Finset (Fin d)), X ≠ U i := by
    intro i _
    simpa only [U, A, LaurentSeries.algebraMap_apply] using
      SEAFieldVeluLaurentResidual59.actual_source_x_ne_constant a b (u i) d twoNonzero
  have h := finite_kernel_log_derivative Finset.univ U X hdistinct
  have hmap : P.map A =
      ∏ i : Fin d, (Polynomial.X - Polynomial.C (U i)) := by
    simp [P, U, A, u, cyclicKernel, Polynomial.map_prod,
      Polynomial.map_sub, Polynomial.map_X, Polynomial.map_C]
  rw [← hmap] at h
  simpa only [P, X, U, A, u, Polynomial.derivative_map,
    Polynomial.eval_map, Polynomial.aeval_def,
    LaurentSeries.algebraMap_apply] using h


theorem actual_kernel_pair_sum
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let Y := sourceY a b (2 * d + 1) (by omega)
    let P := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let u : Fin d → F := fun i =>
      WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
    ∑ i : Fin d, 2 * Y / (X - HahnSeries.C (u i)) =
      (2 * Y * Polynomial.aeval X P.derivative) /
        Polynomial.aeval X P := by
  dsimp only
  let X := sourceX a b (2 * d + 1) (by omega)
  let Y := sourceY a b (2 * d + 1) (by omega)
  let P := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
  let u : Fin d → F := fun i =>
    WeierstrassCurve.Affine.Point.xCoord (halfPoint point d i)
  have hrec := actual_kernel_reciprocal_sum
    d twoNonzero a b point
  dsimp only at hrec
  calc
    (∑ i : Fin d, 2 * Y / (X - HahnSeries.C (u i))) =
        2 * Y * (∑ i : Fin d, (X - HahnSeries.C (u i))⁻¹) := by
      simp only [div_eq_mul_inv, Finset.mul_sum]
    _ = 2 * Y *
        (Polynomial.aeval X P.derivative / Polynomial.aeval X P) := by
      rw [← hrec]
    _ = (2 * Y * Polynomial.aeval X P.derivative) /
        Polynomial.aeval X P := by ring


theorem actual_kernel_invariant_second_host_even_prefix
    (d : Nat) (degree : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (k : ℕ) (within : k < d) :
    let kernel := cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d
    let K := Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel
    let H := SEAFieldKernelRecovery59.cyclicLogDerivative d a b point
      (actualSourceCoefficients a b (2 * d + 1) (by omega))
    (LaurentSeries.derivative F
      ((2 * sourceY a b (2 * d + 1) (by omega) *
        Polynomial.aeval (sourceX a b (2 * d + 1) (by omega)) kernel.derivative) / K)).coeff
        ((2 * k : ℕ) : ℤ) =
      (2 : F) * PowerSeries.coeff k (evenSecondLogOperator H) := by
  dsimp only
  calc
    _ = (LaurentSeries.derivative F
          (LaurentSeries.derivative F
            (Polynomial.aeval (sourceX a b (2 * d + 1) (by omega))
              (cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d)) /
            Polynomial.aeval (sourceX a b (2 * d + 1) (by omega))
              (cyclicKernel WeierstrassCurve.Affine.Point.xCoord point d))).coeff
              ((2 * k : ℕ) : ℤ) :=
      (actual_kernel_second_log_even_prefix_eq
        d degree twoNonzero denominators a b point k within).symm
    _ = _ := actual_source_z_kernel_host_even_cell
      d twoNonzero a b point k


theorem actual_velu_x_host_even_cell
    (d : Nat) (degree : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (k : ℕ) (within : k < d) :
    let X := sourceX a b (2 * d + 1) (by omega)
    let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
    let U : Fin d → LaurentSeries F := fun i => HahnSeries.C (u i)
    let H := SEAFieldKernelRecovery59.cyclicLogDerivative d a b point
      (actualSourceCoefficients a b (2 * d + 1) (by omega))
    letI := cyclicFintype point d order
    (sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
      (veluX (shortCurve a b) (AddSubgroup.zmultiples point))).coeff
        ((2 * k : ℕ) : ℤ) =
      (((((2 * d + 1 : ℕ) : LaurentSeries F) * X) -
          2 * (∑ i : Fin d, U i)) : LaurentSeries F).coeff
        ((2 * k : ℕ) : ℤ) -
        (2 : F) * PowerSeries.coeff k (evenSecondLogOperator H) := by
  dsimp only
  let _ := cyclicFintype point d order
  have hform := actual_velu_x_single_residual_form
    d twoNonzero a b point order
  have hpair := actual_kernel_pair_sum d twoNonzero a b point
  have hzero := SEAFieldVeluError59.actual_velu_error_even_prefix_zero
    d twoNonzero denominators a b point k within
  dsimp only at hform hpair hzero
  have hpairD := congrArg (LaurentSeries.derivative F) hpair
  conv at hform => rhs; rw [hpairD]
  have hcoeff := congrArg
    (fun q : LaurentSeries F => q.coeff ((2 * k : ℕ) : ℤ)) hform
  simp only [HahnSeries.coeff_add, HahnSeries.coeff_sub] at hcoeff
  rw [hzero, add_zero] at hcoeff
  have hhost := actual_kernel_invariant_second_host_even_prefix
    d degree twoNonzero denominators a b point k within
  dsimp only at hhost
  rw [hhost] at hcoeff
  exact hcoeff


omit [DecidableEq F] in
theorem source_x_even_cell
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) (k : ℕ) :
    (sourceX a b (2 * d + 1) (by omega)).coeff ((2 * k : ℕ) : ℤ) =
      actualSourceCoefficients a b (2 * d + 1) (by omega) k := by
  change
    ((HahnSeries.single (-2) 1 : LaurentSeries F) *
      (SEAElkiesInvariantXUnit.invariantXUnit a b (2 * d + 1) (by omega) :
        LaurentSeries F)).coeff ((2 * k : ℕ) : ℤ) = _
  rw [SEAVeluGenericZTranscendence.generic_source_z_x_eq_even_laurent a b (2 * d + 1) twoNonzero (by omega)]
  have hindex : (((2 * k : ℕ) : ℤ) : ℤ) = 2 * (k : ℤ) := by omega
  rw [hindex, evenLaurent_coeff_double]
  change
    ((HahnSeries.single (-1) 1 : LaurentSeries F) *
      (actualWpUnit a b (2 * d + 1) (by omega) :
        LaurentSeries F)).coeff (k : ℤ) =
      PowerSeries.coeff (k + 1)
        (actualWpUnit a b (2 * d + 1) (by omega))
  rw [HahnSeries.coeff_single_mul]
  simp only [one_mul]
  have hshift : (k : ℤ) - (-1) = ((k + 1 : ℕ) : ℤ) := by omega
  rw [hshift, LaurentSeries.coeff_coe_powerSeries]


noncomputable def actualQuotientCoefficients
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) (k : ℕ) : F := by
  let _ := cyclicFintype point d order
  exact (sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
    (veluX (shortCurve a b) (AddSubgroup.zmultiples point))).coeff
      ((2 * k : ℕ) : ℤ)

theorem actual_quotient_positive_target_equation
    (d : Nat) (degree : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (k : ℕ) (positive : 0 < k) (within : k < d) :
    (2 : F) * PowerSeries.coeff k
        (evenSecondLogOperator
          (SEAFieldKernelRecovery59.cyclicLogDerivative d a b point
            (actualSourceCoefficients a b (2 * d + 1) (by omega)))) =
      ((2 * d + 1 : ℕ) : F) *
          actualSourceCoefficients a b (2 * d + 1) (by omega) k -
        actualQuotientCoefficients d twoNonzero a b point order k := by
  let _ := cyclicFintype point d order
  have h := actual_velu_x_host_even_cell
    d degree twoNonzero denominators a b point order k within
  dsimp only at h
  change _ = _ - _ at h
  unfold actualQuotientCoefficients
  change _ = _ - _
  have hsource := source_x_even_cell d twoNonzero a b k
  have hsum :
      ((2 : LaurentSeries F) *
        (∑ i : Fin d, HahnSeries.C (Point.xCoord (halfPoint point d i)))).coeff
          ((2 * k : ℕ) : ℤ) = 0 := by
    change (HahnSeries.C (2 : F) *
      (∑ i : Fin d, HahnSeries.C (Point.xCoord (halfPoint point d i)) :
        LaurentSeries F)).coeff ((2 * k : ℕ) : ℤ) = 0
    rw [HahnSeries.C_mul_eq_smul, HahnSeries.coeff_smul]
    simp [HahnSeries.coeff_sum, HahnSeries.C_apply,
      Nat.ne_of_gt positive]
  rw [HahnSeries.coeff_sub, hsum, sub_zero] at h
  have hscale :
      (((2 * d + 1 : ℕ) : LaurentSeries F) *
        sourceX a b (2 * d + 1) (by omega)).coeff ((2 * k : ℕ) : ℤ) =
      ((2 * d + 1 : ℕ) : F) *
        (sourceX a b (2 * d + 1) (by omega)).coeff ((2 * k : ℕ) : ℤ) := by
    change (HahnSeries.C (((2 * d + 1 : ℕ) : F)) *
      sourceX a b (2 * d + 1) (by omega)).coeff ((2 * k : ℕ) : ℤ) = _
    rw [HahnSeries.C_mul_eq_smul, HahnSeries.coeff_smul, smul_eq_mul]
  rw [hscale, hsource] at h
  linear_combination h


theorem actual_quotient_cell_eq_local
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) (k : ℕ) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    actualQuotientCoefficients d twoNonzero a b point order k =
      PowerSeries.coeff (k + 1) (normalizedVeluX a b U roots) := by
  dsimp only
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  have h := SEAVeluGenericActualLocalX.actual_velu_x_normalized_local_series
    a b point d order twoNonzero
  dsimp only at h
  have hcoeff := congrArg
    (fun S : LaurentSeries F =>
      S.coeff ((2 * (k + 1) : ℕ) : ℤ)) h
  rw [HahnSeries.coeff_single_mul, one_mul] at hcoeff
  have hindex : (((2 * (k + 1) : ℕ) : ℤ) - 2) =
      ((2 * k : ℕ) : ℤ) := by omega
  rw [hindex] at hcoeff
  have hdouble : ((2 * (k + 1) : ℕ) : ℤ) =
      2 * ((k + 1 : ℕ) : ℤ) := by omega
  rw [hdouble, evenLaurent_coeff_double,
    LaurentSeries.coeff_coe_powerSeries] at hcoeff
  unfold actualQuotientCoefficients
  exact hcoeff

end Cryptopals.SEAFieldVeluKernelCells59
