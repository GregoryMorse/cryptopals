import CurveGeneratorCoreInputs
import CurveGeneratorNewtonPrices
import SEAEtaGeneratorWork

set_option autoImplicit false
set_option Elab.async false

/-! The complete two eta cores at uniform original-input envelopes.
All size caps feed the actual preparation/Newton/extraction/normalization
budgets; no generated row, measured height or success premise is supplied. -/
namespace Cryptopals.CurveGeneratorCorePrices

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaNewtonLayout
open CurveGeneratorLayoutBounds CurveGeneratorSeedBounds CurveGeneratorPowerSumPrices
open CurveGeneratorPreparationPrices CurveGeneratorCoreInputs

def corePrice (field level verification : Nat) : Nat :=
  powerSumPrice field level verification+basisPrice field level verification+4+
    CurveGeneratorNewtonPrices.loopPrice field level (precisionCap level verification) (stagesCap level) (polynomialSlopeCap field level verification)+
    CurveGeneratorExtractionPrices.rowsPrice field (precisionCap level verification) level
      (extractionInputCap field level verification) (basisSeed field level verification) (level+2)

theorem newton_budget_bound (context : Context) (route : Route) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaNewtonLoop.budget context route (newtonConfig context route ell verification) ≤
      CurveGeneratorNewtonPrices.loopPrice field level (precisionCap level verification) (stagesCap level) (polynomialSlopeCap field level verification) :=
  CurveGeneratorNewtonPrices.loop_bound context route _ _ _ _ _ _ (domain context route ell verification positive)
    (sized context route field ell level verification modulus positive within)

theorem weights_bound (ell level verification : Nat) (positive : 0 < ell) (within : ell ≤ level) :
    ∀ input ∈ SEAEtaNewtonCoreWork.weights ell, input.weight ≤ level ∧ input.weight < SEAEtaParameterBounds.precision ell verification := by
  intro input member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  have reached : (i : Nat) ≤ ell+1 := by omega
  have weight := SEAEtaParameterBounds.weight_bound ell i positive reached
  have pole := pole_bound ell level positive within
  have inside := SEAEtaParameterBounds.weight_inside ell verification i positive reached
  exact ⟨by change SEAEtaParameterBounds.weight ell i ≤ level; omega,inside⟩

theorem extraction_budget_bound (context : Context) (route : Route) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    (match route with
     | .series => SEAEtaNewtonCoreWork.seriesExtractionBudget context ell verification
     | .polynomial => SEAEtaNewtonCoreWork.polynomialExtractionBudget context ell verification) ≤
      CurveGeneratorExtractionPrices.rowsPrice field (precisionCap level verification) level
        (extractionInputCap field level verification) (basisSeed field level verification) (level+2) := by
  have precision := precision_bound ell level verification positive within
  have basis := basis_seed_bound context field ell level verification modulus positive within
  have count : (SEAEtaNewtonCoreWork.weights ell).length ≤ level+2 := by rw [SEAEtaNewtonCoreWork.weights,List.length_ofFn]; omega
  cases route with
  | series =>
      exact CurveGeneratorExtractionPrices.rows_bound context field _ _ _ _ _ _ _ _ _ modulus precision
        (series_input_bound context field ell level verification modulus positive within) basis count (weights_bound ell level verification positive within)
  | polynomial =>
      exact CurveGeneratorExtractionPrices.rows_bound context field _ _ _ _ _ _ _ _ _ modulus precision
        (matrix_input_bound context field ell level verification modulus positive within) basis count (weights_bound ell level verification positive within)

theorem core_budget_bound (context : Context) (route : Route) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaNewtonCoreWork.budget context route ell verification ≤ corePrice field level verification := by
  have sums := power_sum_bound context field ell level verification modulus positive within
  have basis := basis_bound context field ell level verification modulus positive within
  have newton := newton_budget_bound context route field ell level verification modulus positive within
  have extraction := extraction_budget_bound context route field ell level verification modulus positive within
  unfold SEAEtaNewtonCoreWork.budget SEAEtaNewtonCoreWork.prepareBudget corePrice
  cases route <;> dsimp only [newtonConfig,SEAEtaNewtonSourceExtraction.precision] at newton extraction ⊢ <;> omega

theorem core_complete_cost (context : Context) (route : Route) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    (SEAEtaNewtonCoreWork.compute context route ell verification).work ≤ corePrice field level verification :=
  (SEAEtaNewtonCoreWork.complete_cost context route ell verification positive).trans
    (core_budget_bound context route field ell level verification modulus positive within)

theorem normalization_mono (count width bits N W B : Nat) (hc : count ≤ N) (hw : width ≤ W) (hb : bits ≤ B) :
    SEAEtaNormalizeWork.budget count width bits ≤ SEAEtaNormalizeWork.budget N W B := by
  have countBits := Nat.size_le_size hc
  have widthBits := Nat.size_le_size hw
  unfold SEAEtaNormalizeWork.budget SEAEtaNormalizeWork.appendBudget SEAEtaNormalizeWork.reverseBudget SEAEtaNormalizeWork.indexUnit
    SEAEtaTrimWork.budget SEAEtaTrimWork.stepBudget SEAEtaTrimWork.copyBudget SEAEtaTrimWork.unitBound
  gcongr

def normalizationPrice (field level verification : Nat) : Nat :=
  SEAEtaNormalizeWork.budget (level+2) (level+1) (outputCap field level verification)

theorem normalization_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaNormalizedBounds.budget context ell verification ≤ normalizationPrice field level verification :=
  normalization_mono _ _ _ _ _ _ (by omega)
    (by have pole := pole_bound ell level positive within; change SEAEtaParameters.sourceV ell+1 ≤ level+1; omega)
    (output_height_bound context field ell level verification modulus positive within)

def metadataPrice (level verification : Nat) : Nat := 2*(2*(precisionCap level verification).size+1)^2+16
def bodyPrice (field level verification : Nat) : Nat :=
  CurveGeneratorDivisionPrices.denominatorPrice field (stagesCap level) (stagesCap level).size+
    corePrice field level verification+normalizationPrice field level verification+metadataPrice level verification+6

theorem metadata_bound (ready : SEAEtaEntryData.Ready) (level : Nat) (positive : 0 < ready.ell) (within : ready.ell ≤ level) :
    SEAEtaGeneratorWork.metadataWork ready ≤ metadataPrice level ready.verification := by
  have precision := precision_bound ready.ell level ready.verification positive within
  have pole : SEAEtaParameters.sourceV ready.ell ≤ precisionCap level ready.verification := by
    have v := SEAEtaParameterBounds.precision_covers ready.ell ready.verification
    omega
  have first := charge_bound (SEAEtaParameterBounds.precision ready.ell ready.verification) (SEAEtaParameters.sourceV ready.ell)
    (precisionCap level ready.verification) precision pole
  have second := charge_bound (SEAEtaParameterBounds.precision ready.ell ready.verification-SEAEtaParameters.sourceV ready.ell) 1
    (precisionCap level ready.verification) (by omega) (by unfold precisionCap; omega)
  simp only [Nat.cast_one] at second
  unfold SEAEtaGeneratorWork.metadataWork metadataPrice
  dsimp only
  omega

theorem body_budget_bound (ready : SEAEtaEntryData.Ready) (field level : Nat)
    (modulus : modulusBits ready.context ≤ field) (positive : 0 < ready.ell) (within : ready.ell ≤ level) :
    SEAEtaGeneratorWork.bodyBudget ready ≤ bodyPrice field level ready.verification := by
  have denominators := CurveGeneratorDivisionPrices.denominator_bound ready.context field _ _ _ _ modulus
    (stages_bound ready.ell level within) (Nat.size_le_size (stages_bound ready.ell level within))
  have core := core_budget_bound ready.context ready.route field ready.ell level ready.verification modulus positive within
  have normalized := normalization_bound ready.context field ready.ell level ready.verification modulus positive within
  have metadata := metadata_bound ready level positive within
  unfold SEAEtaGeneratorWork.bodyBudget bodyPrice
  omega

end Cryptopals.CurveGeneratorCorePrices
