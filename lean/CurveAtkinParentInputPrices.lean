import CurveQuotientTargetInputPrices
import SEAAtkinParentWork
import SEAObservationFastWork

set_option autoImplicit false
set_option Elab.async false

/-! All original-input Atkin parent summands, then the complete actual
fast-observation prefix. Both rejecting and accepting paths are covered;
independent specialization, fresh quotient and all target work remain paid. -/
namespace Cryptopals.CurveAtkinParentInputPrices

open SEAEtaNewtonLayout

theorem prelude_mono (p ell level : Nat) (a b : Int) (selected : ell ≤ level) :
    SEAAtkinParentPreludeWork.budget p ell a b ≤ SEAAtkinParentPreludeWork.budget p level a b := by
  have header := CurveMembershipTailInputPrices.header_mono p ell level selected
  unfold SEAAtkinParentPreludeWork.budget
  omega

theorem header_mono (p ell level input : Nat) (selected : ell ≤ level) :
    SEAAtkinWholeHeaderWork.budget p ell input ≤ SEAAtkinWholeHeaderWork.budget p level input := by
  have indices := Nat.size_le_size selected
  unfold SEAAtkinWholeHeaderWork.budget SEAAtkinWholeHeaderWork.boundaryBudget
  gcongr

def wholePrice (host : Bool) (p level verification input : Nat) [Fact (Nat.Prime p)] : Nat :=
  SEAAtkinWholeHeaderWork.budget p level input+CurveSpecializationInputPrices.specializationPrice host p level verification input+
    SEAAtkinDegreeShapeWork.budget p level (level+2)+SEAQuotientConstructionWork.budget p.size (level+1)+
    SEAAtkinWholeScaleWork.budget p+SEAAtkinWholeInput.constantBudget p+
    CurveQuotientTargetInputPrices.targetPrice p.size (level+1)
      (CurveGeneratorCoreInputs.outputCap p.size level verification) (level+2) (level+1) level (p.size+3)+16

theorem whole_bound (host : Bool) (p ell level verification input : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (positive : 0 < ell) (selected : ell ≤ level) :
    SEAAtkinWholeProgram.budget host p ell integerRelation verification input ≤ wholePrice host p level verification input := by
  have header := header_mono p ell level input selected
  have bits := CurveSpecializationInputPrices.relation_bits host p ell level verification integerRelation positive selected
  have columns := CurveSpecializationInputPrices.relation_width ell level positive selected
  have fiber := CurveSpecializationInputPrices.specialization_mono host p (ell+2) (SEAElkiesRelationWork.width ell)
    (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) input (level+2) (level+1)
    (CurveGeneratorCoreInputs.outputCap p.size level verification) input (by omega) columns bits (Nat.le_refl _)
  have shape := CurveAtkinDegreeInputPrices.shape_mono p ell (ell+2) level (level+2) selected (by omega)
  have quotient := CurveAtkinQuotientInputPrices.construction_mono p.size (ell+1) p.size (level+1) (Nat.le_refl _) (by omega)
  have target := CurveQuotientTargetInputPrices.target_bound host p (ell+1)
    (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
    (ell+2) ell (SEAEtaParameters.sourceS ell) (p.size+3) (level+1)
    (CurveGeneratorCoreInputs.outputCap p.size level verification) (level+2) (level+1) level (p.size+3)
    (by omega) bits (by omega) columns selected (CurveGeneratorLayoutBounds.scale_bound ell) (Nat.le_refl _)
  unfold SEAAtkinWholeProgram.budget SEAAtkinWholeFiberWork.budget wholePrice CurveSpecializationInputPrices.specializationPrice
  omega

theorem finish_mono (ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinParentProgram.finishBudget ell ≤ SEAAtkinParentProgram.finishBudget level := by
  have indices := Nat.size_le_size (show ell+1 ≤ level+1 by omega)
  unfold SEAAtkinParentProgram.finishBudget
  gcongr

def parentPrice (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (level verification : Nat) : Nat :=
  SEAAtkinParentPreludeWork.budget p level a b+CurveSpecializationInputPrices.generatedPrice host p level verification p.size+
    CurveAtkinDegreeInputPrices.degreePrice p level (level+2)+wholePrice host p level verification p.size+
    SEAAtkinCandidatePublicWork.budget level (p : Int) (level+1)+SEAAtkinParentProgram.finishBudget level+12

theorem budget_bound (host : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (selected : ell ≤ level) :
    SEAAtkinParentProgram.budget host p ell a b integerRelation verification route ≤ parentPrice host p a b level verification := by
  have prelude := prelude_mono p ell level a b selected
  have generated := CurveSpecializationInputPrices.budget_bound host p ell level verification p.size integerRelation route positive selected
  have degree := CurveAtkinDegreeInputPrices.parent_degree_bound host p ell level selected
  have whole := whole_bound host p ell level verification p.size integerRelation positive selected
  have candidates := CurveAtkinCandidateInputPrices.budget_mono ell (ell+1) level (level+1) (p : Int) selected (by omega)
  have finish := finish_mono ell level selected
  unfold SEAAtkinParentProgram.budget parentPrice
  omega

theorem complete_cost (host : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (selected : ell ≤ level) :
    (SEAAtkinParentProgram.compute host p ell a b integerRelation verification route).work ≤ parentPrice host p a b level verification :=
  (SEAAtkinParentWork.complete_cost host p ell a b integerRelation verification route).trans
    (budget_bound host p ell level verification a b integerRelation route positive selected)

noncomputable def fastPrice (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (level verification : Nat) : Nat :=
  CurveElkiesParentInputPrices.parentPrice host p a b level verification+
    SEAElkiesParentBoundaryWork.budget p level+parentPrice host p a b level verification+6

theorem fast_bound (host : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (selected : ell ≤ level) :
    SEAObservationFastWork.budget host p ell a b integerRelation verification route ≤ fastPrice host p a b level verification := by
  have elkies := CurveElkiesParentInputPrices.budget_bound host p ell level verification a b integerRelation route positive selected
  have boundary := CurveRootPrefixInputPrices.boundary_mono p ell level selected
  have atkin := budget_bound host p ell level verification a b integerRelation route positive selected
  unfold SEAObservationFastWork.budget fastPrice
  omega

theorem fast_complete_cost (host : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (verifyObservations ordinary : Bool) (positive : 0 < ell) (selected : ell ≤ level) :
    (SEAObservationFastProgram.compute host p ell a b integerRelation verification route verifyObservations ordinary).work ≤
      fastPrice host p a b level verification :=
  (SEAObservationFastWork.complete_cost host p ell a b integerRelation verification route verifyObservations ordinary).trans
    (fast_bound host p ell level verification a b integerRelation route positive selected)

theorem selected_fast_bound {p : Nat} [Fact (Nat.Prime p)]
    (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp = true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEAObservationStepContext.fastBudget config step ≤
      fastPrice config.csharp p config.a config.b (CurveAuxiliarySharpProduct.bound p) config.verification := by
  have three := CurveGeneratorGeneratedJoin.auxiliary_three step
  exact fast_bound config.csharp p step.ell _ config.verification config.a config.b config.integerRelation config.route
    (by omega) (CurveAuxiliarySharpGenerated.sea_bound config room step member)

end Cryptopals.CurveAtkinParentInputPrices
