import CurveGeneratorOriginalBounds
import SEAElkiesGeneratedSpecializationWork

set_option autoImplicit false
set_option Elab.async false

/-! Original-input prices for the actual generated relation specializer.
The Horner operands include the unreduced integer coefficients, the saved
accumulator product and the supplied j operand. No generated array height
or successful relation is a premise of the budget substitution. -/
namespace Cryptopals.CurveSpecializationInputPrices

open SEASeriesReductionWork SEAEtaNewtonLayout

theorem reduction_mono (context : Context) (input bound : Nat) (within : input ≤ bound) :
    SEASeriesReductionWork.budget context input ≤ SEASeriesReductionWork.budget context bound := by
  cases mode : context.modulus with
  | none => simp only [SEASeriesReductionWork.budget,mode]; exact Nat.le_refl _
  | some p => simp only [SEASeriesReductionWork.budget,mode]; gcongr

theorem index_mono (width bound : Nat) (within : width ≤ bound) :
    SEAElkiesSpecializeRowWork.indexUnit width ≤ SEAElkiesSpecializeRowWork.indexUnit bound := by
  have bits := Nat.size_le_size within
  unfold SEAElkiesSpecializeRowWork.indexUnit
  gcongr

theorem append_mono (count bound : Nat) (within : count ≤ bound) :
    SEAEtaNormalizeWork.appendBudget count ≤ SEAEtaNormalizeWork.appendBudget bound := by
  have bits := Nat.size_le_size within
  unfold SEAEtaNormalizeWork.appendBudget SEAEtaNormalizeWork.indexUnit
  gcongr

theorem operand_mono (p bits jBits bound jBound : Nat) (coefficients : bits ≤ bound) (point : jBits ≤ jBound) :
    SEAElkiesSpecializeRowWork.operandBits p bits jBits ≤ SEAElkiesSpecializeRowWork.operandBits p bound jBound := by
  unfold SEAElkiesSpecializeRowWork.operandBits
  omega

theorem row_cell_mono (context : Context) (p width bits jBits bound cap jCap : Nat)
    (length : width ≤ bound) (coefficients : bits ≤ cap) (point : jBits ≤ jCap) :
    SEAElkiesSpecializeRowWork.cellBudget context p width bits jBits ≤
      SEAElkiesSpecializeRowWork.cellBudget context p bound cap jCap := by
  have operand := operand_mono p bits jBits cap jCap coefficients point
  have reduced := reduction_mono context _ _ operand
  have indices := index_mono width bound length
  unfold SEAElkiesSpecializeRowWork.cellBudget SEAElkiesSpecializeRowWork.controlBudget
  gcongr

theorem row_mono (context : Context) (p width bits jBits bound cap jCap : Nat)
    (length : width ≤ bound) (coefficients : bits ≤ cap) (point : jBits ≤ jCap) :
    SEAElkiesSpecializeRowWork.budget context p width bits jBits ≤
      SEAElkiesSpecializeRowWork.budget context p bound cap jCap := by
  have cell := row_cell_mono context p width bits jBits bound cap jCap length coefficients point
  have indices := index_mono width bound length
  unfold SEAElkiesSpecializeRowWork.budget SEAElkiesSpecializeRowWork.headerBudget
  gcongr

theorem rows_mono (context : Context) (p count width bits jBits countCap widthCap bitsCap jCap : Nat)
    (rows : count ≤ countCap) (length : width ≤ widthCap) (coefficients : bits ≤ bitsCap) (point : jBits ≤ jCap) :
    SEAElkiesSpecializeRowsWork.budget context p count width bits jBits ≤
      SEAElkiesSpecializeRowsWork.budget context p countCap widthCap bitsCap jCap := by
  have row := row_mono context p width bits jBits widthCap bitsCap jCap length coefficients point
  have append := append_mono count countCap rows
  have finalAppend := append_mono (count+1) (countCap+1) (by omega)
  unfold SEAElkiesSpecializeRowsWork.budget SEAElkiesSpecializeRowsWork.collectBudget SEAElkiesSpecializeRowsWork.finishBudget
  gcongr

theorem specialization_mono (csharp : Bool) (p count width bits jBits countCap widthCap bitsCap jCap : Nat)
    [Fact (Nat.Prime p)] (rows : count ≤ countCap) (length : width ≤ widthCap)
    (coefficients : bits ≤ bitsCap) (point : jBits ≤ jCap) :
    SEAElkiesSpecializeWork.budget csharp p count width bits jBits p.size ≤
      SEAElkiesSpecializeWork.budget csharp p countCap widthCap bitsCap jCap p.size := by
  have body := rows_mono (SEAElkiesSpecializeWork.targetContext csharp p) p count width bits jBits
    countCap widthCap bitsCap jCap rows length coefficients point
  unfold SEAElkiesSpecializeWork.budget
  omega

theorem relation_width (ell level : Nat) (positive : 0 < ell) (within : ell ≤ level) :
    SEAElkiesRelationWork.width ell ≤ level+1 := by
  have pole := CurveGeneratorLayoutBounds.pole_bound ell level positive within
  change SEAEtaParameters.sourceV ell+1 ≤ level+1
  omega

theorem relation_bits (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (positive : 0 < ell) (within : ell ≤ level) :
    SEAElkiesRelationWork.coefficientBits csharp p ell integerRelation verification ≤
      CurveGeneratorCoreInputs.outputCap p.size level verification :=
  CurveGeneratorCoreInputs.output_height_bound (SEAElkiesRelationInput.context csharp p integerRelation)
    p.size ell level verification (CurveGeneratorOriginalBounds.context_bound csharp p integerRelation) positive within

def specializationPrice (csharp : Bool) (p level verification jBits : Nat) [Fact (Nat.Prime p)] : Nat :=
  SEAElkiesSpecializeWork.budget csharp p (level+2) (level+1)
    (CurveGeneratorCoreInputs.outputCap p.size level verification) jBits p.size

def generatedPrice (csharp : Bool) (p level verification jBits : Nat) [Fact (Nat.Prime p)] : Nat :=
  CurveGeneratorOriginalBounds.generatorPrice p level verification+
    specializationPrice csharp p level verification jBits+5

theorem budget_bound (csharp : Bool) (p ell level verification jBits : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (within : ell ≤ level) :
    SEAElkiesGeneratedSpecializationWork.budget csharp p ell integerRelation verification route jBits ≤
      generatedPrice csharp p level verification jBits := by
  have generation := CurveGeneratorOriginalBounds.relation_budget_bound csharp p ell level verification
    integerRelation route positive within
  have specializer := specialization_mono csharp p (ell+2) (SEAElkiesRelationWork.width ell)
    (SEAElkiesRelationWork.coefficientBits csharp p ell integerRelation verification) jBits
    (level+2) (level+1) (CurveGeneratorCoreInputs.outputCap p.size level verification) jBits
    (by omega) (relation_width ell level positive within)
    (relation_bits csharp p ell level verification integerRelation positive within) (Nat.le_refl _)
  unfold SEAElkiesGeneratedSpecializationWork.budget generatedPrice specializationPrice
  omega

theorem complete_cost (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (integerRelation : Bool) (route : Route) (three : 3 ≤ ell) (strict : ell < p) (within : ell ≤ level)
    (j : Int) (jBits : Nat) (point : j.natAbs.size ≤ jBits) :
    (SEAElkiesGeneratedSpecializationWork.compute csharp p ell integerRelation verification route j).work ≤
      generatedPrice csharp p level verification jBits :=
  (SEAElkiesGeneratedSpecializationWork.complete_cost csharp p ell three strict integerRelation verification route j jBits point).trans
    (budget_bound csharp p ell level verification jBits integerRelation route (by omega) within)

end Cryptopals.CurveSpecializationInputPrices
