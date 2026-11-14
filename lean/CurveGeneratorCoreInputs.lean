import CurveGeneratorPowerSumPrices
import CurveGeneratorNewtonBounds
import CurveGeneratorExtractionPrices
import SEAEtaNormalizedBounds

set_option autoImplicit false
set_option Elab.async false

/-! The actual two source layouts instantiate every resource premise.
Raw histories and product/total prefixes are derived from the executed
source program, without an accepted Newton transcript. -/
namespace Cryptopals.CurveGeneratorCoreInputs

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaNewtonLayout
open CurveGeneratorLayoutBounds CurveGeneratorSeedBounds CurveGeneratorPowerSumPrices CurveGeneratorNewtonBounds

def newtonConfig (context : Context) (route : Route) (ell verification : Nat) : Config :=
  match route with
  | .series => SEAEtaNewtonSourceInputs.config context ell verification
  | .polynomial => SEAEtaNewtonPolynomialInputs.polynomialConfig context ell verification

def newtonSources (context : Context) (route : Route) (ell verification : Nat) : Nat → List Int :=
  match route with
  | .series => SEAEtaNewtonSourceInputs.sums context ell verification
  | .polynomial => SEAEtaNewtonPolynomialInputs.polynomialSums context ell verification

def matrixCap (field level verification : Nat) : Nat := (stagesCap level).size+rowRaw field level verification+field
def extractionInputCap (field level verification : Nat) : Nat :=
  coefficientCap field (precisionCap level verification) (stagesCap level) (polynomialSlopeCap field level verification)+
    matrixCap field level verification
def outputCap (field level verification : Nat) : Nat :=
  CurveGeneratorExtractionPrices.heightCap field (extractionInputCap field level verification) (basisSeed field level verification) (level+1)

theorem sized (context : Context) (route : Route) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    Sized context (newtonConfig context route ell verification) field level (precisionCap level verification)
      (stagesCap level) (polynomialSlopeCap field level verification) := by
  refine ⟨modulus,?_,?_,?_,?_,?_⟩
  · cases route <;> exact within
  · cases route <;> exact Nat.le_of_lt (pole_bound ell level positive within)
  · cases route <;> exact precision_bound ell level verification positive within
  · cases route <;> exact stages_bound ell level within
  · cases route with
    | series =>
        have bound := source_slope_bound context field ell level verification modulus positive within
        change SEAEtaNewtonSourceInputs.sourceSlope context ell verification ≤ polynomialSlopeCap field level verification
        unfold polynomialSlopeCap
        omega
    | polynomial => exact polynomial_slope_bound context field ell level verification modulus positive within

theorem domain (context : Context) (route : Route) (ell verification : Nat) (positive : 0 < ell) :
    Domain (newtonConfig context route ell verification) := by
  cases route
  · exact SEAEtaNewtonSourceInputs.selected_domain context ell verification positive
  · exact SEAEtaNewtonPolynomialInputs.selected_polynomial_domain context ell verification positive

theorem series_input_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaNewtonCoreWork.seriesInputBits context ell verification ≤ extractionInputCap field level verification := by
  have coefficient := coefficient_bound context (newtonConfig context .series ell verification) field level
    (precisionCap level verification) (stagesCap level) (polynomialSlopeCap field level verification) (ell+1)
    (sized context .series field ell level verification modulus positive within) (Nat.le_refl _)
  unfold extractionInputCap
  exact coefficient.trans (Nat.le_add_right _ _)

theorem matrix_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaPowerSumsWork.matrixBits context ell verification ≤ matrixCap field level verification := by
  have raw := raw_height_bound context field ell level verification (ell+1) modulus positive within (Nat.le_refl _)
  have reduced := output_bound context field _ _ modulus raw
  have stageBits := Nat.size_le_size (stages_bound ell level within)
  unfold SEAEtaPowerSumsWork.matrixBits SEAEtaPowerSumsBounds.matrixBits matrixCap
  change max (ell+1).size (SEASeriesReductionWork.outputBits context _) ≤ _
  omega

theorem matrix_input_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaPowerSumsWork.matrixBits context ell verification ≤ extractionInputCap field level verification :=
  (matrix_bound context field ell level verification modulus positive within).trans (Nat.le_add_left _ _)

theorem output_height_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaNormalizedBounds.bits context ell verification ≤ outputCap field level verification :=
  CurveGeneratorExtractionPrices.height_bound context field _ _ _ _ _ _ modulus
    (series_input_bound context field ell level verification modulus positive within)
    (basis_seed_bound context field ell level verification modulus positive within)
    (by have pole := pole_bound ell level positive within; change SEAEtaParameters.sourceV ell+1 ≤ level+1; omega)

theorem sources_bounded (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (positive : 0 < ell) :
    SEAEtaNewtonGeneration.SourcesBounded context (newtonConfig context route ell verification) (newtonSources context route ell verification) := by
  cases route
  · exact SEAEtaNewtonSourceInputs.sources_bounded context ell verification positive
  · exact SEAEtaNewtonPolynomialInputs.polynomial_sources_bounded context ell verification positive
      (SEAEtaNewtonPolynomialInputs.actual_extraction_accepted context ell verification)

theorem actual_history_bound (context : Context) (route : Route) (field ell level verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    ∀ row ∈ SEAEtaNewtonLoop.matrix (SEAEtaNewtonLoop.compute context route (newtonConfig context route ell verification)
      (newtonSources context route ell verification)), Bounded row
      (coefficientCap field (precisionCap level verification) (stagesCap level) (polynomialSlopeCap field level verification)) := by
  have history := SEAEtaNewtonHistoryBounds.complete_uniform_rows context route (newtonConfig context route ell verification)
    (newtonSources context route ell verification) (domain context route ell verification positive) (sources_bounded context route ell verification positive)
  have cap := coefficient_bound context (newtonConfig context route ell verification) field level (precisionCap level verification)
    (stagesCap level) (polynomialSlopeCap field level verification) _ (sized context route field ell level verification modulus positive within) (Nat.le_refl _)
  exact fun row member => bounded_mono _ _ _ (history row member) cap

end Cryptopals.CurveGeneratorCoreInputs
