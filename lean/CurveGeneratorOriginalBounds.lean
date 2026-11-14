import CurveGeneratorCorePrices
import SEAElkiesRelationWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete original eta-relation entry with its fresh validation, both
coefficient contexts and both Newton orders. The price uses original
field/level/verification inputs and contains no observed matrix parameter. -/
namespace Cryptopals.CurveGeneratorOriginalBounds

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaNewtonLayout
open CurveGeneratorLayoutBounds CurveGeneratorCoreInputs CurveGeneratorCorePrices CurveGeneratorPreparationPrices

def levelPrice (level : Nat) : Nat := 3*(2*(level+3).size+1)^2+13+SEAEtaLevelWork.budget level
def entryPrice (p level verification : Nat) : Nat :=
  levelPrice level+SEASeriesContextValidation.cost none+SEASeriesContextValidation.cost (some (p : Int))+
    SchoofCrtStepWork.charge (verification : Int) 0+54
def generatorPrice (p level verification : Nat) : Nat := entryPrice p level verification+bodyPrice p.size level verification+2

theorem trial_mono (ell level : Nat) (within : ell ≤ level) : SEAEtaLevelWork.budget ell ≤ SEAEtaLevelWork.budget level := by
  have root := Nat.sqrt_le_sqrt within
  have bits := Nat.size_le_size within
  unfold SEAEtaLevelWork.budget SEAEtaLevelWork.stepBudget
  gcongr

theorem level_bound (ell level : Nat) (within : ell ≤ level) : SEAEtaLevelGuard.budget (ell : Int) ≤ levelPrice level := by
  have first := charge_bound ell 3 (level+3) (by omega) (by omega)
  have second := charge_bound ell 1 (level+3) (by omega) (by omega)
  have third := charge_bound ell 2 (level+3) (by omega) (by omega)
  simp only [Nat.cast_ofNat,Nat.cast_one] at first second third
  have trial := trial_mono ell level within
  unfold SEAEtaLevelGuard.budget SEAEtaLevelGuard.comparison SEAEtaLevelGuard.parity SEAEtaLevelGuard.initial levelPrice
  simp only [Int.toNat_natCast]
  omega

theorem context_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool) :
    modulusBits (SEAElkiesRelationInput.context csharp p integerRelation) ≤ p.size := by
  cases integerRelation
  · exact Nat.le_refl _
  · exact Nat.zero_le _

theorem entry_bound (p ell level verification : Nat) (integerRelation : Bool) (route : Route) (within : ell ≤ level) :
    SEAEtaEntryData.budget (SEAElkiesRelationInput.input p ell integerRelation verification route) ≤ entryPrice p level verification := by
  have levelBound := level_bound ell level within
  have modulus : SEASeriesContextValidation.cost (SEAElkiesRelationInput.input p ell integerRelation verification route).modulus ≤
      SEASeriesContextValidation.cost none+SEASeriesContextValidation.cost (some (p : Int)) := by
    cases integerRelation
    · exact Nat.le_add_left _ _
    · exact Nat.le_add_right _ _
  unfold SEAEtaEntryData.budget SEAEtaEntryChecks.budget entryPrice
  dsimp only [SEAElkiesRelationInput.input] at modulus ⊢
  change _+_+SchoofCrtStepWork.charge (verification : Int) 0+44+10 ≤ _
  omega

theorem relation_budget_bound (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (within : ell ≤ level) :
    SEAElkiesRelationWork.budget csharp p ell integerRelation verification route ≤ generatorPrice p level verification := by
  have entry := entry_bound p ell level verification integerRelation route within
  have body := body_budget_bound (SEAElkiesRelationInput.ready csharp p ell integerRelation verification route) p.size level
    (context_bound csharp p integerRelation) positive within
  unfold SEAElkiesRelationWork.budget generatorPrice
  dsimp only [SEAElkiesRelationInput.ready] at body ⊢
  omega

theorem complete_cost (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (integerRelation : Bool) (route : Route) (three : 3 ≤ ell) (within : ell ≤ level) :
    (SEAElkiesRelationWork.compute csharp p ell integerRelation verification route).work ≤ generatorPrice p level verification :=
  (SEAElkiesRelationWork.complete_cost csharp p ell three integerRelation verification route).trans
    (relation_budget_bound csharp p ell level verification integerRelation route (by omega) within)

theorem coefficients_bound (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (integerRelation : Bool) (route : Route) (three : 3 ≤ ell) (strict : ell < p) (within : ell ≤ level) :
    SEAEtaNormalizeWork.InputsBounded (SEAElkiesRelationWork.relation csharp p ell integerRelation verification route).coefficients
      (level+1) (outputCap p.size level verification) := by
  have original := SEAElkiesRelationWork.coefficient_bounds csharp p ell three strict integerRelation verification route
  have height := output_height_bound (SEAElkiesRelationInput.context csharp p integerRelation) p.size ell level verification
    (context_bound csharp p integerRelation) (by omega) within
  have width : SEAElkiesRelationWork.width ell ≤ level+1 := by
    have pole := pole_bound ell level (by omega) within
    change SEAEtaParameters.sourceV ell+1 ≤ level+1
    omega
  intro row member
  have bounds := original row member
  exact ⟨bounds.1.trans width,fun value present => (bounds.2 value present).trans height⟩

theorem rows_bound (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (integerRelation : Bool) (route : Route) (three : 3 ≤ ell) (strict : ell < p) (within : ell ≤ level) :
    (SEAElkiesRelationWork.relation csharp p ell integerRelation verification route).coefficients.length ≤ level+2 := by
  rw [SEAElkiesRelationWork.row_count csharp p ell three strict integerRelation verification route]
  omega

end Cryptopals.CurveGeneratorOriginalBounds
