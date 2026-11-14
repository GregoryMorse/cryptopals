import CurveRegularProgramPrices
import CurveSpecializationInputPrices
import CurveKernelOriginalInputBounds
import CurveVeluInputPrices
import SEAElkiesRegularAttemptWork

set_option autoImplicit false
set_option Elab.async false

/-! Original-input complete regular proposal, followed by the already
checked constructor/Vélu price substitutions. Only the explicitly named
checked-quotient remainder is left for the next R9.2b component; it is the
actual source budget, not a caller-provided fee. -/
namespace Cryptopals.CurveRegularProposalInputPrices

open SEAEtaNewtonLayout

def bodyPrice (csharp : Bool) (p level verification : Nat) (a b : Int) (gBits : Nat) : Nat :=
  let bits := CurveGeneratorCoreInputs.outputCap p.size level verification
  SEARegularScalarInstance.inputBudget csharp p a+SEARegularScalarInstance.inputBudget csharp p b+
    (SEAFieldScalarWork.normalizeBudget p gBits+(if csharp then 1 else 0))+
    SEARegularTargetWork.prepareBudget p bits (level+2) (level+1) level 12+
    SEARegularTargetWork.fourthBudget p bits (level+2) (level+1) level 12+
    SEARegularTargetWork.finishBudget p bits (level+2) (level+1) level 12+6

def proposalPrice (csharp : Bool) (p level verification : Nat) (a b : Int) (gBits : Nat) : Nat :=
  bodyPrice csharp p level verification a b gBits+SEAElkiesRegularProposalWork.copyBudget p+2

theorem body_budget_bound (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int) (gBits : Nat)
    (integerRelation : Bool) (positive : 0 < ell) (within : ell ≤ level) :
    SEAElkiesRegularProposalWork.bodyBudget csharp p ell integerRelation verification a b gBits ≤
      bodyPrice csharp p level verification a b gBits := by
  have coefficients : SEAElkiesRegularProposalWork.coefficientBits csharp p ell integerRelation verification ≤
      CurveGeneratorCoreInputs.outputCap p.size level verification :=
    CurveSpecializationInputPrices.relation_bits csharp p ell level verification integerRelation positive within
  have columns : SEAElkiesRegularProposalWork.width ell ≤ level+1 := CurveSpecializationInputPrices.relation_width ell level positive within
  have scale := CurveGeneratorLayoutBounds.scale_bound ell
  have prepare := CurveRegularProgramPrices.prepare_budget_bound p
    (SEAElkiesRegularProposalWork.coefficientBits csharp p ell integerRelation verification) (ell+2) (SEAElkiesRegularProposalWork.width ell)
    ell (SEAEtaParameters.sourceS ell) (CurveGeneratorCoreInputs.outputCap p.size level verification) (level+2) (level+1) level 12
    coefficients (by omega) columns scale
  have fourth := CurveRegularProgramPrices.fourth_budget_bound p
    (SEAElkiesRegularProposalWork.coefficientBits csharp p ell integerRelation verification) (ell+2) (SEAElkiesRegularProposalWork.width ell)
    ell (SEAEtaParameters.sourceS ell) (CurveGeneratorCoreInputs.outputCap p.size level verification) (level+2) (level+1) level 12
    coefficients (by omega) columns within scale
  have finish := CurveRegularProgramPrices.finish_budget_bound p
    (SEAElkiesRegularProposalWork.coefficientBits csharp p ell integerRelation verification) (ell+2) (SEAElkiesRegularProposalWork.width ell)
    ell (SEAEtaParameters.sourceS ell) (CurveGeneratorCoreInputs.outputCap p.size level verification) (level+2) (level+1) level 12
    coefficients (by omega) columns within
  unfold SEAElkiesRegularProposalWork.bodyBudget bodyPrice
  dsimp only
  omega

theorem budget_bound (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int) (gBits : Nat)
    (integerRelation : Bool) (positive : 0 < ell) (within : ell ≤ level) :
    SEAElkiesRegularProposalWork.budget csharp p ell integerRelation verification a b gBits ≤
      proposalPrice csharp p level verification a b gBits := by
  have body := body_budget_bound csharp p ell level verification a b gBits integerRelation positive within
  unfold SEAElkiesRegularProposalWork.budget proposalPrice
  omega

theorem complete_cost (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (route : Route)
    (input : SEAElkiesRegularProposalWork.Input csharp p ell integerRelation verification route)
    (a b g : Int) (gBits : Nat) (point : g.natAbs.size ≤ gBits) (within : ell ≤ level) :
    (SEAElkiesRegularProposalWork.compute csharp p ell three strict integerRelation verification route input a b g).work ≤
      proposalPrice csharp p level verification a b gBits :=
  (SEAElkiesRegularProposalWork.complete_cost csharp p ell three strict integerRelation verification route input a b g gBits point).trans
    (budget_bound csharp p ell level verification a b gBits integerRelation (by omega) within)

theorem attempt_budget_bound (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (positive : 0 < ell) (within : ell ≤ level) :
    SEAElkiesRegularAttemptWork.budget csharp p ell a b integerRelation verification ≤
      proposalPrice csharp p level verification a b p.size+CurveKernelOriginalInputBounds.price p a b level+
        CurveVeluInputPrices.price p a b level+SEAElkiesCheckedAttemptWork.budget csharp p a b ell+4 := by
  have proposal := budget_bound csharp p ell level verification a b p.size integerRelation positive within
  have kernel := CurveKernelOriginalInputBounds.budget_bound p ell level a b within
  have velu := CurveVeluInputPrices.original_budget_bound p ell level a b within
  unfold SEAElkiesRegularAttemptWork.budget SEAElkiesKernelAttemptWork.budget SEAElkiesKernelAttemptWork.verifyBudget
  omega

variable {p : Nat} [Fact (Nat.Prime p)]

theorem selected_proposal_budget (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp = true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEAElkiesRegularProposalWork.budget config.csharp p step.ell config.integerRelation config.verification config.a config.b p.size ≤
      proposalPrice config.csharp p (CurveAuxiliarySharpProduct.bound p) config.verification config.a config.b p.size := by
  have three := CurveGeneratorGeneratedJoin.auxiliary_three step
  exact budget_bound config.csharp p step.ell _ config.verification config.a config.b p.size config.integerRelation
    (by omega) (CurveAuxiliarySharpGenerated.sea_bound config room step member)

theorem selected_attempt_budget (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp = true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEAElkiesRegularAttemptWork.budget config.csharp p step.ell config.a config.b config.integerRelation config.verification ≤
      proposalPrice config.csharp p (CurveAuxiliarySharpProduct.bound p) config.verification config.a config.b p.size+
        CurveKernelOriginalInputBounds.price p config.a config.b (CurveAuxiliarySharpProduct.bound p)+
        CurveVeluInputPrices.price p config.a config.b (CurveAuxiliarySharpProduct.bound p)+
        SEAElkiesCheckedAttemptWork.budget config.csharp p config.a config.b step.ell+4 := by
  have three := CurveGeneratorGeneratedJoin.auxiliary_three step
  exact attempt_budget_bound config.csharp p step.ell _ config.verification config.a config.b config.integerRelation
    (by omega) (CurveAuxiliarySharpGenerated.sea_bound config room step member)

end Cryptopals.CurveRegularProposalInputPrices
