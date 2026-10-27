import SEAEtaParameterWork
import SEAEtaQuotientWork
import SEAEtaPowerSumsBounds

set_option autoImplicit false

/-! Complete pre-Newton eta power-sum construction with the actual selected
parameters. All coefficient bounds and costs are original-input functions.
Argument/primality/denominator validation belongs to the outer entry. -/
namespace Cryptopals.SEAEtaPowerSumsWork

open SEASeriesReductionWork SEAEtaParameters SEAEtaParameterBounds

def finalControls (ell : Nat) : Nat :=
  4*SchoofCrtStepWork.charge ell 1+SchoofCrtStepWork.charge ell 2+
    SchoofCrtStepWork.charge (ell+2 : Nat) (ell+1 : Nat)+8

structure Report where
  rows : List (List Int)
  first : List Int
  second : List Int
  work : Nat

def compute (context : Context) (ell verification : Nat) : Report :=
  let s := sourceS ell
  let v := sourceV ell
  let p := precision ell verification
  let prepared := SEAEtaQuotientWork.compute context ell s p
  let made := SEAEtaPowerSumsLoop.run context prepared.unit prepared.reciprocal ell s v p (ell+1)
  ⟨made.rows,made.first,made.second,
    SEAEtaParameterWork.searchWork context.csharp ell+SEAEtaParameterWork.selectedWork ell verification+
      SEAEtaParameterWork.weightsWork ell+prepared.work+made.work+finalControls ell+12⟩

def unitBits (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaQuotientBounds.unitBits context ell (sourceS ell) (precision ell verification)
def reciprocalBits (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaQuotientBounds.reciprocalBits context ell (sourceS ell) (precision ell verification)

def budget (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaParameterWork.searchBudget ell verification+6*SEAEtaParameterWork.unit ell verification+7+
    SEAEtaParameterWork.weightsBudget ell verification+
    SEAEtaQuotientWork.budget context ell (sourceS ell) (precision ell verification)+
    SEAEtaPowerSumsLoop.budget context ell (sourceS ell) (sourceV ell) (precision ell verification)
      (unitBits context ell verification) (reciprocalBits context ell verification) (ell+1)+finalControls ell+12

theorem complete_cost (context : Context) (ell verification : Nat) (positive : 0<ell) :
    (compute context ell verification).work≤budget context ell verification := by
  have hp := precision_positive ell verification
  have search := SEAEtaParameterWork.search_cost context.csharp ell verification
  have selected := SEAEtaParameterWork.selected_cost ell verification positive
  have weights := SEAEtaParameterWork.weights_cost ell verification positive
  have prepared := SEAEtaQuotientWork.complete_cost context ell (sourceS ell) (precision ell verification) positive hp
  have hu := SEAEtaQuotientWork.unit_bounds context ell (sourceS ell) (precision ell verification) positive hp
  have hr := SEAEtaQuotientWork.reciprocal_bounds context ell (sourceS ell) (precision ell verification) positive hp
  have loop := SEAEtaPowerSumsLoop.complete_cost context _ _ ell (sourceS ell) (sourceV ell) (precision ell verification)
    (unitBits context ell verification) (reciprocalBits context ell verification) (ell+1) positive hu hr
  dsimp only [compute,budget] at *
  omega

theorem rows_erasure (context : Context) (ell verification : Nat) :
    (compute context ell verification).rows=SEAEtaPowerSumsLoop.rows context
      (SEAEtaQuotientWork.compute context ell (sourceS ell) (precision ell verification)).unit
      (SEAEtaQuotientWork.compute context ell (sourceS ell) (precision ell verification)).reciprocal
      ell (sourceS ell) (sourceV ell) (precision ell verification) (ell+1) := SEAEtaPowerSumsLoop.rows_state context _ _ _ _ _ _ _

theorem row_count (context : Context) (ell verification : Nat) : (compute context ell verification).rows.length=ell+2 := by
  exact SEAEtaPowerSumsLoop.rows_length context _ _ _ _ _ _ _

theorem every_row_length (context : Context) (ell verification : Nat) :
    ∀ values∈(compute context ell verification).rows,values.length=precision ell verification :=
  SEAEtaPowerSumsLoop.every_row_length context _ _ _ _ _ _ _ (precision_positive ell verification)

def matrixBits (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaPowerSumsBounds.matrixBits context ell (sourceS ell) (precision ell verification)
    (unitBits context ell verification) (reciprocalBits context ell verification) (ell+1)

theorem every_row_bounds (context : Context) (ell verification : Nat) (positive : 0<ell) :
    ∀ values∈(compute context ell verification).rows,Bounded values (matrixBits context ell verification) :=
  SEAEtaPowerSumsBounds.every_row_bounds context _ _ _ _ _ _ _ _ _
    (SEAEtaQuotientWork.unit_bounds context ell (sourceS ell) _ positive (precision_positive ell verification))
    (SEAEtaQuotientWork.reciprocal_bounds context ell (sourceS ell) _ positive (precision_positive ell verification))

theorem first_length (context : Context) (ell verification : Nat) (positive : 0<ell) :
    (compute context ell verification).first.length=expanded ell verification :=
  SEAEtaPowerSumsLoop.first_length context _ _ _ _ _ _ _ positive (precision_positive ell verification)

theorem second_length (context : Context) (ell verification : Nat) :
    (compute context ell verification).second.length=precision ell verification :=
  SEAEtaPowerSumsLoop.second_length context _ _ _ _ _ _ _ (precision_positive ell verification)

end Cryptopals.SEAEtaPowerSumsWork
