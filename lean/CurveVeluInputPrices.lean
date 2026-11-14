import CurveKernelSeriesInputPrices
import SEAElkiesKernelAttemptWork

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Original-input prices for the separately executed Vélu comparison.
The actual returned kernel supplies its degree and coefficient heights;
every unreduced Newton/Vélu register is priced by the source program.
This separate call is not silently treated as a shared constructor cache. -/
namespace Cryptopals.CurveVeluInputPrices

open CurveCoefficientProgramPrices SEAElkiesKernelPriceInputs

theorem literal_scalar_operations :
    ∀ instruction ∈ SEAVeluRowPrograms.code, scalarOperation instruction.operation := by
  simp [SEAVeluRowPrograms.code,scalarOperation]

theorem row_heights_mono (p bits cap : Nat) (within : bits ≤ cap) :
    ∀ index, SEAVeluRowPrograms.widths p bits index ≤ SEAVeluRowPrograms.widths p cap index :=
  program_heights (SEAVeluRowPrograms.runtime false p) scalarOperation
    (scalar_height p) SEAVeluRowPrograms.code literal_scalar_operations
    6 (fun _ => bits) (fun _ => cap) (fun _ => within)

theorem row_budget_mono (p bits cap : Nat) (within : bits ≤ cap) :
    SEAVeluRowPrograms.budget p bits ≤ SEAVeluRowPrograms.budget p cap :=
  program_budget (SEAVeluRowPrograms.runtime false p) scalarOperation
    (scalar_height p) (scalar_price p) SEAVeluRowPrograms.code literal_scalar_operations
    6 (fun _ => bits) (fun _ => cap) (fun _ => within)

theorem head_mono (p bits length bitsCap lengthCap : Nat) (height : bits ≤ bitsCap) (width : length ≤ lengthCap) :
    SEAVeluHeadWork.budget p bits length ≤ SEAVeluHeadWork.budget p bitsCap lengthCap := by
  have normalized := SEAFieldScalarWork.normalize_budget_mono p bits bitsCap height
  have indices := Nat.size_le_size (show length+3 ≤ lengthCap+3 by omega)
  unfold SEAVeluHeadWork.budget SEAVeluHeadWork.controlBudget
  gcongr

theorem frame_mono (p parameters length parameterCap lengthCap : Nat) (height : parameters ≤ parameterCap) (width : length ≤ lengthCap) :
    SEAVeluPreparedWork.frameBits p parameters length ≤ SEAVeluPreparedWork.frameBits p parameterCap lengthCap := by
  have indices := Nat.size_le_size width
  unfold SEAVeluPreparedWork.frameBits
  omega

theorem preparation_mono (p bits length bitsCap lengthCap : Nat) (height : bits ≤ bitsCap) (width : length ≤ lengthCap) :
    SEAVeluPreparedWork.preparationBudget p bits length ≤ SEAVeluPreparedWork.preparationBudget p bitsCap lengthCap := by
  have head := head_mono p bits length bitsCap lengthCap height width
  have indices := Nat.size_le_size width
  unfold SEAVeluPreparedWork.preparationBudget
  gcongr

theorem prepared_mono (p parameters bits length parameterCap bitsCap lengthCap : Nat)
    (input : parameters ≤ parameterCap) (height : bits ≤ bitsCap) (width : length ≤ lengthCap) :
    SEAVeluPreparedWork.budget p parameters bits length ≤ SEAVeluPreparedWork.budget p parameterCap bitsCap lengthCap := by
  have prepare := preparation_mono p bits length bitsCap lengthCap height width
  have row := row_budget_mono p _ _ (frame_mono p parameters length parameterCap lengthCap input width)
  unfold SEAVeluPreparedWork.budget
  omega

theorem header_mono (p bits length bitsCap lengthCap : Nat) (height : bits ≤ bitsCap) (width : length ≤ lengthCap) :
    SEAVeluHeaderWork.budget p bits length ≤ SEAVeluHeaderWork.budget p bitsCap lengthCap := by
  have normalized := SEAFieldScalarWork.normalize_budget_mono p bits bitsCap height
  have indices := Nat.size_le_size width
  unfold SEAVeluHeaderWork.budget SEAVeluHeaderWork.controlBits
  gcongr

theorem validation_mono (p parameters bits length parameterCap bitsCap lengthCap : Nat)
    (input : parameters ≤ parameterCap) (height : bits ≤ bitsCap) (width : length ≤ lengthCap) :
    SEAVeluValidationWork.budget p parameters bits length ≤ SEAVeluValidationWork.budget p parameterCap bitsCap lengthCap := by
  have header := header_mono p bits length bitsCap lengthCap height width
  have prepared := prepared_mono p parameters bits length parameterCap bitsCap lengthCap input height width
  unfold SEAVeluValidationWork.budget
  omega

theorem comparison_mono (p bits cap : Nat) (within : bits ≤ cap) :
    SEAVeluTargetCheck.comparisonBudget p bits ≤ SEAVeluTargetCheck.comparisonBudget p cap := by
  have normalized := SEAFieldScalarWork.normalize_budget_mono p bits cap within
  unfold SEAVeluTargetCheck.comparisonBudget SEAVeluTargetNormalize.budget
  omega

theorem budget_mono (p parameters bits target length parameterCap bitsCap targetCap lengthCap : Nat)
    (input : parameters ≤ parameterCap) (height : bits ≤ bitsCap) (output : target ≤ targetCap) (width : length ≤ lengthCap) :
    SEAVeluTargetCheck.budget p parameters bits target length ≤ SEAVeluTargetCheck.budget p parameterCap bitsCap targetCap lengthCap := by
  have validate := validation_mono p parameters bits length parameterCap bitsCap lengthCap input height width
  have compare := comparison_mono p target targetCap output
  unfold SEAVeluTargetCheck.budget
  omega

def price (p : Nat) (a b : Int) (level : Nat) : Nat :=
  SEAVeluTargetCheck.budget p (parameterHeight p a b) p.size p.size (SEAKernelConstructionPrograms.degree level+1)

theorem original_budget_bound (p ell level : Nat) (a b : Int) (within : ell ≤ level) :
    SEAElkiesKernelAttemptWork.veluBudget p a b ell ≤ price p a b level :=
  budget_mono p (parameterHeight p a b) p.size p.size (SEAKernelConstructionPrograms.degree ell+1)
    (parameterHeight p a b) p.size p.size (SEAKernelConstructionPrograms.degree level+1)
    (Nat.le_refl _) (Nat.le_refl _) (Nat.le_refl _) (by have degree := CurveKernelSeriesInputPrices.degree_mono ell level within; omega)

theorem constructed_complete_cost (csharp : Bool) (p ell level : Nat) [Fact (Nat.Prime p)] (a b : Int) (target : Int×Int×Int)
    (kernel : List Int) (within : ell ≤ level) (canonical : SEAVeluPreparedWork.Canonical p target)
    (built : (SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2).value=some kernel) :
    (SEAVeluTargetCheck.compute csharp p a b kernel target).work ≤ price p a b level := by
  have parameters := SEAElkiesKernelAttemptWork.parameter_bounds p a b
  have shape := (SEAElkiesConstructedKernelMeaning.returned_answer csharp p ell a b target.1 target.2.1 target.2.2 kernel built).1
  have coefficients := SEAElkiesConstructedKernelMeaning.returned_bits csharp p ell a b target.1 target.2.1 target.2.2 kernel built
  have actual := (SEAVeluTargetCheck.complete_bounded csharp p (parameterHeight p a b) p.size p.size
    a b parameters.2.1 parameters.2.2 kernel coefficients target (SEAVeluTargetNormalize.canonical_within p target canonical)).1
  rw [shape] at actual
  exact actual.trans (original_budget_bound p ell level a b within)

end Cryptopals.CurveVeluInputPrices
