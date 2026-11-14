import CurveKernelSeriesInputPrices
import CurveAuxiliarySharpGenerated
import SEAElkiesKernelAttemptWork
import SEAElkiesRegularProposalWork

set_option autoImplicit false
set_option Elab.async false

/-! Actual original-curve and selected-auxiliary joins for the complete
kernel constructor. Target-coordinate heights come from source canonicality;
the original signed a,b operands keep their unreduced input heights. -/
namespace Cryptopals.CurveKernelOriginalInputBounds

open SEAElkiesKernelPriceInputs

def price (p : Nat) (a b : Int) (level : Nat) : Nat :=
  SEAKernelConstructionPrograms.budget p (parameterHeight p a b) level

theorem original_parameters (p : Nat) (a b : Int) :
    p.size ≤ parameterHeight p a b ∧ a.natAbs.size ≤ parameterHeight p a b ∧ b.natAbs.size ≤ parameterHeight p a b :=
  SEAElkiesKernelAttemptWork.parameter_bounds p a b

theorem target_parameters (p : Nat) (a b : Int) (target : Int×Int×Int)
    (canonical : SEAVeluPreparedWork.Canonical p target) :
    target.1.natAbs.size ≤ parameterHeight p a b ∧ target.2.1.natAbs.size ≤ parameterHeight p a b ∧
      target.2.2.natAbs.size ≤ parameterHeight p a b := by
  have field := (original_parameters p a b).1
  have actual := SEAVeluTargetNormalize.canonical_within p target canonical
  exact ⟨actual.1.trans field,actual.2.1.trans field,actual.2.2.trans field⟩

theorem budget_bound (p ell level : Nat) (a b : Int) (within : ell ≤ level) :
    SEAElkiesKernelAttemptWork.kernelBudget p a b ell ≤ price p a b level :=
  CurveKernelSeriesInputPrices.budget_bound p (parameterHeight p a b) ell (parameterHeight p a b) level (Nat.le_refl _) within

theorem complete_cost (csharp : Bool) (p ell level : Nat) [Fact (Nat.Prime p)] (a b : Int) (target : Int×Int×Int)
    (canonical : SEAVeluPreparedWork.Canonical p target) (within : ell ≤ level) :
    (SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2).work ≤ price p a b level := by
  have original := original_parameters p a b
  have produced := target_parameters p a b target canonical
  exact CurveKernelSeriesInputPrices.complete_cost csharp p (parameterHeight p a b) ell (parameterHeight p a b) level
    a b target.1 target.2.1 target.2.2 (Nat.le_refl _) within original.2.1 original.2.2 produced.1 produced.2.1 produced.2.2

theorem returned_operands (csharp : Bool) (p ell level : Nat) [Fact (Nat.Prime p)] (a b : Int) (target : Int×Int×Int)
    (kernel : List Int) (within : ell ≤ level)
    (returned : (SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2).value=some kernel) :
    kernel.length ≤ SEAKernelConstructionPrograms.degree level+1 ∧ SEASeriesReductionWork.Bounded kernel p.size := by
  have shape := (SEAElkiesConstructedKernelMeaning.returned_answer csharp p ell a b target.1 target.2.1 target.2.2 kernel returned).1
  have coefficients := SEAElkiesConstructedKernelMeaning.returned_bits csharp p ell a b target.1 target.2.1 target.2.2 kernel returned
  have degree := CurveKernelSeriesInputPrices.degree_mono ell level within
  exact ⟨by omega,coefficients⟩

theorem proposal_supplies_cost (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (route : SEAEtaNewtonLayout.Route)
    (input : SEAElkiesRegularProposalWork.Input csharp p ell integerRelation verification route)
    (a b g : Int) (target : Int×Int×Int) (within : ell ≤ level)
    (produced : (SEAElkiesRegularProposalWork.compute csharp p ell three strict integerRelation verification route input a b g).value=some target) :
    (SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2).work ≤ price p a b level :=
  complete_cost csharp p ell level a b target
    (SEAElkiesRegularProposalWork.returned_canonical csharp p ell three strict integerRelation verification route input a b g target produced) within

variable {p : Nat} [Fact (Nat.Prime p)]

theorem selected_budget (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp = true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEAElkiesKernelAttemptWork.kernelBudget p config.a config.b step.ell ≤
      price p config.a config.b (CurveAuxiliarySharpProduct.bound p) :=
  budget_bound p step.ell _ config.a config.b (CurveAuxiliarySharpGenerated.sea_bound config room step member)

theorem selected_complete_cost (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp = true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647)
    (target : Int×Int×Int) (canonical : SEAVeluPreparedWork.Canonical p target) :
    (SEAKernelConstructionPrograms.compute config.csharp p step.ell config.a config.b target.1 target.2.1 target.2.2).work ≤
      price p config.a config.b (CurveAuxiliarySharpProduct.bound p) :=
  complete_cost config.csharp p step.ell _ config.a config.b target canonical
    (CurveAuxiliarySharpGenerated.sea_bound config room step member)

end Cryptopals.CurveKernelOriginalInputBounds
