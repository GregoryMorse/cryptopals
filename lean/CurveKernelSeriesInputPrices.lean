import CurveCoefficientInputPrices
import CurveGeneratorOriginalBounds
import SEAKernelConstructionPrograms

set_option autoImplicit false
set_option Elab.async false

/-! Full kernel-series and construction price substitution. Degrees,
precisions, raw parameter heights and all retained power/extraction loops
are replaced by original-input envelopes, including failed prefixes. -/
namespace Cryptopals.CurveKernelSeriesInputPrices

open CurveCoefficientInputPrices

theorem log_prepare_mono (p input degree inputCap degreeCap : Nat) (height : input ≤ inputCap) (width : degree ≤ degreeCap) :
    SEAKernelSeriesPrograms.logPrepareBudget p input degree ≤ SEAKernelSeriesPrograms.logPrepareBudget p inputCap degreeCap := by
  have normalized := SEAFieldScalarWork.normalize_budget_mono p input inputCap height
  have indices := Nat.size_le_size width
  have counter := counter_mono degree degreeCap width
  unfold SEAKernelSeriesPrograms.logPrepareBudget
  gcongr

theorem log_mono (p input ell degree count inputCap level degreeCap countCap : Nat)
    (height : input ≤ inputCap) (auxiliary : ell ≤ level) (width : degree ≤ degreeCap) (rows : count ≤ countCap) :
    SEAKernelSeriesPrograms.logBudget p input ell degree count ≤ SEAKernelSeriesPrograms.logBudget p inputCap level degreeCap countCap := by
  have prepare := log_prepare_mono p input degree inputCap degreeCap height width
  have row := log_row_mono p 0 ell 0 level (Nat.le_refl _) auxiliary
  have counter := counter_mono ell level auxiliary
  unfold SEAKernelSeriesPrograms.logBudget
  gcongr

theorem exp_prepare_mono (degree cap : Nat) (within : degree ≤ cap) :
    SEAKernelSeriesPrograms.expPrepareBudget degree ≤ SEAKernelSeriesPrograms.expPrepareBudget cap := by
  have counter := counter_mono degree cap within
  unfold SEAKernelSeriesPrograms.expPrepareBudget
  gcongr

theorem exp_mono (p degree count degreeCap countCap : Nat) (width : degree ≤ degreeCap) (rows : count ≤ countCap) :
    SEAKernelSeriesPrograms.expBudget p degree count ≤ SEAKernelSeriesPrograms.expBudget p degreeCap countCap := by
  have prepare := exp_prepare_mono degree degreeCap width
  have row := exp_row_mono p 0 degree 0 degreeCap (Nat.le_refl _) width
  have counter := counter_mono degree degreeCap width
  unfold SEAKernelSeriesPrograms.expBudget
  gcongr

theorem compose_mono (p input ell degree inputCap level degreeCap : Nat)
    (height : input ≤ inputCap) (auxiliary : ell ≤ level) (width : degree ≤ degreeCap) :
    SEAKernelSeriesCompose.budget p input ell degree ≤ SEAKernelSeriesCompose.budget p inputCap level degreeCap := by
  have logarithm := log_mono p input ell degree (degree-1) inputCap level degreeCap (degreeCap-1) height auxiliary width (by omega)
  have exponential := exp_mono p degree degree degreeCap degreeCap width width
  unfold SEAKernelSeriesCompose.budget
  omega

theorem multiply_mono (p left right precision leftCap rightCap precisionCap : Nat)
    (first : left ≤ leftCap) (second : right ≤ rightCap) (width : precision ≤ precisionCap) :
    SEAKernelMultiplyWork.budget p left right precision ≤ SEAKernelMultiplyWork.budget p leftCap rightCap precisionCap := by
  have indices := Nat.size_le_size width
  unfold SEAKernelMultiplyWork.budget SEAKernelDenseProduct.budget SEAKernelDenseProduct.controls
    SEASeriesMultiplyWork.width SEASeriesMultiplyWork.controlBudget SEASeriesDotWork.stepBudget
    SEAKernelSeriesPrograms.counterBudget SEAKernelNormalizeWork.budget SEAFieldScalarWork.normalizeBudget
  gcongr

theorem power_mono (p degree count degreeCap countCap : Nat) (width : degree ≤ degreeCap) (rows : count ≤ countCap) :
    SEAKernelPowerPrograms.budget p degree count ≤ SEAKernelPowerPrograms.budget p degreeCap countCap := by
  have prepare := exp_prepare_mono degree degreeCap width
  have multiplied := multiply_mono p p.size p.size (degree+1) p.size p.size (degreeCap+1)
    (Nat.le_refl _) (Nat.le_refl _) (by omega)
  have counter := counter_mono degree degreeCap width
  unfold SEAKernelPowerPrograms.budget
  gcongr

theorem unit_mono (degree cap : Nat) (within : degree ≤ cap) :
    SEAKernelPowerBuffers.unitBudget degree ≤ SEAKernelPowerBuffers.unitBudget cap := by
  have counter := counter_mono degree cap within
  unfold SEAKernelPowerBuffers.unitBudget
  gcongr

theorem residual_mono (p degree count degreeCap countCap : Nat) (width : degree ≤ degreeCap) (rows : count ≤ countCap) :
    SEAKernelResidualLoop.budget p degree count ≤ SEAKernelResidualLoop.budget p degreeCap countCap := by
  have counter := counter_mono (degree+1) (degreeCap+1) (by omega)
  unfold SEAKernelResidualLoop.budget
  gcongr

theorem extraction_mono (p degree count degreeCap countCap : Nat) (width : degree ≤ degreeCap) (rows : count ≤ countCap) :
    SEAKernelExtractionPrograms.budget p degree count ≤ SEAKernelExtractionPrograms.budget p degreeCap countCap := by
  have counter := counter_mono (degree+1) (degreeCap+1) (by omega)
  have residual := residual_mono p degree (degree+1) degreeCap (degreeCap+1) width (by omega)
  unfold SEAKernelExtractionPrograms.budget SEAKernelExtractionPrograms.initialBudget SEAKernelExtractionPrograms.stepBudget
  gcongr

theorem checks_mono (p degree cap : Nat) (within : degree ≤ cap) :
    SEAKernelExtractionChecks.budget p degree ≤ SEAKernelExtractionChecks.budget p cap := by
  have counter := counter_mono (degree+1) (cap+1) (by omega)
  unfold SEAKernelExtractionChecks.budget SEAKernelExtractionChecks.controls SEAKernelZeroScan.budget
  gcongr

theorem degree_mono (ell level : Nat) (within : ell ≤ level) :
    SEAKernelConstructionPrograms.degree ell ≤ SEAKernelConstructionPrograms.degree level := by
  unfold SEAKernelConstructionPrograms.degree SEACoefficientIndices.degree
  omega

theorem header_mono (p ell level : Nat) (within : ell ≤ level) :
    SEAKernelConstructionPrograms.headerBudget p ell ≤ SEAKernelConstructionPrograms.headerBudget p level := by
  have trial := CurveGeneratorOriginalBounds.trial_mono ell level within
  have counter := counter_mono ell level within
  have indices := Nat.size_le_size within
  unfold SEAKernelConstructionPrograms.headerBudget SEAKernelConstructionPrograms.degreeBudget
    SEAKernelHeaderWork.budget SEAKernelHeaderWork.bits
  gcongr

theorem after_series_mono (p degree cap : Nat) (within : degree ≤ cap) :
    SEAKernelConstructionPrograms.afterSeriesBudget p degree ≤ SEAKernelConstructionPrograms.afterSeriesBudget p cap := by
  have powers := power_mono p degree degree cap cap within within
  have unit := unit_mono degree cap within
  have extracted := extraction_mono p degree (degree+1) cap (cap+1) within (by omega)
  have checks := checks_mono p degree cap within
  unfold SEAKernelConstructionPrograms.afterSeriesBudget
  omega

theorem after_coefficients_mono (p input ell degree inputCap level degreeCap : Nat)
    (height : input ≤ inputCap) (auxiliary : ell ≤ level) (width : degree ≤ degreeCap) :
    SEAKernelConstructionPrograms.afterCoefficientsBudget p input ell degree ≤
      SEAKernelConstructionPrograms.afterCoefficientsBudget p inputCap level degreeCap := by
  have series := compose_mono p input ell degree inputCap level degreeCap height auxiliary width
  have after := after_series_mono p degree degreeCap width
  unfold SEAKernelConstructionPrograms.afterCoefficientsBudget
  omega

theorem body_mono (p input ell degree inputCap level degreeCap : Nat)
    (height : input ≤ inputCap) (auxiliary : ell ≤ level) (width : degree ≤ degreeCap) :
    SEAKernelConstructionPrograms.bodyBudget p input ell degree ≤
      SEAKernelConstructionPrograms.bodyBudget p inputCap level degreeCap := by
  have coefficients := kernel_coefficients_mono p input degree inputCap degreeCap height width
  have after := after_coefficients_mono p input ell degree inputCap level degreeCap height auxiliary width
  unfold SEAKernelConstructionPrograms.bodyBudget
  omega

theorem budget_bound (p input ell inputCap level : Nat) (height : input ≤ inputCap) (auxiliary : ell ≤ level) :
    SEAKernelConstructionPrograms.budget p input ell ≤ SEAKernelConstructionPrograms.budget p inputCap level := by
  have header := header_mono p ell level auxiliary
  have body := body_mono p input ell (SEAKernelConstructionPrograms.degree ell) inputCap level
    (SEAKernelConstructionPrograms.degree level) height auxiliary (degree_mono ell level auxiliary)
  unfold SEAKernelConstructionPrograms.budget
  omega

theorem complete_cost (csharp : Bool) (p input ell inputCap level : Nat) [Fact (Nat.Prime p)]
    (a b targetA targetB coordinateSum : Int) (height : input ≤ inputCap) (auxiliary : ell ≤ level)
    (ha : a.natAbs.size ≤ input) (hb : b.natAbs.size ≤ input)
    (hA : targetA.natAbs.size ≤ input) (hB : targetB.natAbs.size ≤ input) (hs : coordinateSum.natAbs.size ≤ input) :
    (SEAKernelConstructionPrograms.compute csharp p ell a b targetA targetB coordinateSum).work ≤
      SEAKernelConstructionPrograms.budget p inputCap level :=
  (SEAKernelConstructionPrograms.complete_cost csharp p input ell a b targetA targetB coordinateSum ha hb hA hB hs).trans
    (budget_bound p input ell inputCap level height auxiliary)

end Cryptopals.CurveKernelSeriesInputPrices
