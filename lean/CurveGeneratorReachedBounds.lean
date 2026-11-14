import CurveGeneratorCoreInputs

set_option autoImplicit false
set_option Elab.async false

/-! Actual Newton histories supply the raw-prefix contracts, including
the current rejected stage. No coefficient arrays, favorable transcript
or successful division is an external premise. -/
namespace Cryptopals.CurveGeneratorReachedBounds

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaNewtonLayout
open CurveGeneratorLayoutBounds CurveGeneratorSeedBounds CurveGeneratorNewtonBounds CurveGeneratorCoreInputs

def report (context : Context) (route : Route) (ell verification : Nat) :=
  SEAEtaNewtonLoop.compute context route (newtonConfig context route ell verification) (newtonSources context route ell verification)

variable (context : Context) (route : Route) (ell verification : Nat) [NeZero ell] [Fact (Nat.Prime ell)]

theorem history_before (index : Nat) (positive : 0 < ell) (reached : index ≤ (report context route ell verification).completed) :
    SEAEtaNewtonGeneration.HistoryBounded context (newtonConfig context route ell verification)
      (report context route ell verification).history index := by
  have history := (SEAEtaNewtonHistoryBounds.complete_history context route (newtonConfig context route ell verification)
    (newtonSources context route ell verification) (domain context route ell verification positive)
    (sources_bounded context route ell verification positive)).1
  change index ≤ (SEAEtaNewtonLoop.compute context route (newtonConfig context route ell verification)
    (newtonSources context route ell verification)).completed at reached
  exact fun i before => history i (by omega)

theorem multiplication_prefix (field level index term cell prefixCount : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level)
    (stage : index ≤ ell+1) (reached : index ≤ (report context route ell verification).completed)
    (termPositive : 0 < term) (termBound : term ≤ index)
    (inside : cell < retained route (newtonConfig context route ell verification) index term) :
    (SEASeriesDotWork.run ((SEASeriesMultiplyWork.terms (newtonSources context route ell verification term)
      ((report context route ell verification).history (index-term)) cell).take prefixCount) 0).value.natAbs.size ≤
      rawProductCap field (precisionCap level verification) (stagesCap level) (polynomialSlopeCap field level verification) := by
  have selected := sized context route field ell level verification modulus positive within
  have stageBound : index ≤ (newtonConfig context route ell verification).stages := by cases route <;> exact stage
  exact raw_multiplication_prefix context route _ _ _ _ _ _ _ _ index term cell prefixCount
    (domain context route ell verification positive) selected stageBound termPositive termBound inside
    (sources_bounded context route ell verification positive) (history_before context route ell verification index positive reached)

theorem total_prefix (field level index count start cell : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level)
    (stage : index ≤ ell+1) (reached : index ≤ (report context route ell verification).completed)
    (startPositive : 0 < start) (range : start+count ≤ index+1) :
    ((SEAEtaNewtonGeneration.source context route (newtonConfig context route ell verification)
      (newtonSources context route ell verification) (report context route ell verification).history index count start (fun _ => 0)).state cell).natAbs.size ≤
      totalCap field (precisionCap level verification) (stagesCap level) (polynomialSlopeCap field level verification) := by
  have selected := sized context route field ell level verification modulus positive within
  have stageBound : index ≤ (newtonConfig context route ell verification).stages := by cases route <;> exact stage
  exact raw_total_prefix context route _ _ _ _ _ _ _ _ index count start cell
    (domain context route ell verification positive) selected stageBound startPositive range
    (sources_bounded context route ell verification positive) (history_before context route ell verification index positive reached)

theorem stage_output (field level index : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level)
    (stage : index ≤ ell+1) (reached : index ≤ (report context route ell verification).completed) (stagePositive : 0 < index) :
    Bounded (SEAEtaNewtonStage.compute context route (newtonConfig context route ell verification)
      (newtonSources context route ell verification) (report context route ell verification).history index).values
      (coefficientCap field (precisionCap level verification) (stagesCap level) (polynomialSlopeCap field level verification)) := by
  have stageBound : index ≤ (newtonConfig context route ell verification).stages := by cases route <;> exact stage
  have output := SEAEtaNewtonStage.output_bounds context route _ _ _ index (domain context route ell verification positive) stagePositive stageBound
    (sources_bounded context route ell verification positive) (history_before context route ell verification index positive reached)
  have cap := coefficient_bound context (newtonConfig context route ell verification) field level (precisionCap level verification)
    (stagesCap level) (polynomialSlopeCap field level verification) index (sized context route field ell level verification modulus positive within) stageBound
  exact bounded_mono _ _ _ output cap

end Cryptopals.CurveGeneratorReachedBounds
