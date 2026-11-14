import CurveMembershipTailInputPrices
import CurveRegularProposalInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Complete public checked-wrapper and trace-finish prices. Arbitrary
canonical-size kernel arrays include empty and wrong-shaped inputs; the
tail is charged only on its original reached domain. The final regular
attempt consumes every proposal/kernel/Velu/checked summand. -/
namespace Cryptopals.CurveCheckedAttemptInputPrices

theorem curve_mono (p bits cap : Nat) (height : bits ≤ cap) :
    SEAElkiesCheckedGuards.curveBudget p bits ≤ SEAElkiesCheckedGuards.curveBudget p cap := by
  have normalized := CurveKernelScreenInputPrices.normalize_mono p (3*bits+6) (3*cap+6) (by omega)
  unfold SEAElkiesCheckedGuards.curveBudget
  gcongr

theorem shape_mono (ell bits length level bitsCap lengthCap : Nat)
    (selected : ell ≤ level) (height : bits ≤ bitsCap) (width : length ≤ lengthCap) :
    SEAElkiesCheckedGuards.shapeBudget ell bits length ≤ SEAElkiesCheckedGuards.shapeBudget level bitsCap lengthCap := by
  have indices := Nat.size_le_size (show ell+length+4 ≤ level+lengthCap+4 by omega)
  unfold SEAElkiesCheckedGuards.shapeBudget SEAElkiesCheckedGuards.shapeBits
  gcongr

def checkedPrice (p : Nat) (a b : Int) (level : Nat) : Nat :=
  SEAKernelHeaderWork.budget p level+
    SEAElkiesCheckedGuards.curveBudget p (SEAElkiesKernelPriceInputs.parameterHeight p a b)+
    SEAElkiesCheckedGuards.shapeBudget level p.size (level+1)+
    CurveMembershipTailInputPrices.tailPrice p a b level+4

theorem tail_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (kernel : List Int)
    (bounded : SEASeriesReductionWork.Bounded kernel p.size) (level : Nat)
    (width : kernel.length ≤ level+1) (selected : ell ≤ level) :
    SEAElkiesCheckedWork.tailBudget csharp p a b ell kernel ≤ CurveMembershipTailInputPrices.tailPrice p a b level := by
  unfold SEAElkiesCheckedWork.tailBudget
  split
  · rename_i domain
    have lowBound : SEASeriesReductionWork.Bounded kernel.dropLast p.size :=
      fun cell member => bounded cell (List.dropLast_subset kernel member)
    have lowWidth : kernel.dropLast.length ≤ level := by
      simp only [List.length_dropLast]
      omega
    exact CurveMembershipTailInputPrices.tail_bound csharp p a b ell kernel.dropLast domain.2.1 domain.2.2 lowBound level lowWidth selected
  · exact Nat.zero_le _

theorem checked_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (kernel : List Int)
    (bounded : SEASeriesReductionWork.Bounded kernel p.size) (level : Nat)
    (width : kernel.length ≤ level+1) (selected : ell ≤ level) :
    SEAElkiesCheckedWork.budget csharp p a b ell kernel ≤ checkedPrice p a b level := by
  have header := CurveMembershipTailInputPrices.header_mono p ell level selected
  have lowBound : SEASeriesReductionWork.Bounded kernel.dropLast p.size :=
    fun cell member => bounded cell (List.dropLast_subset kernel member)
  have height := SEAElkiesKernelPriceInputs.height_exact p (Fact.out : Nat.Prime p).pos a b kernel.dropLast lowBound
  have bits := SEAElkiesKernelPriceInputs.cell_bits_bound kernel p.size bounded
  have shape := shape_mono ell _ kernel.length level p.size (level+1) selected bits width
  have tail := tail_bound csharp p a b ell kernel bounded level width selected
  unfold SEAElkiesCheckedWork.budget checkedPrice
  rw [height]
  omega

theorem checked_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (kernel : List Int)
    (bounded : SEASeriesReductionWork.Bounded kernel p.size) (level : Nat)
    (width : kernel.length ≤ level+1) (selected : ell ≤ level) :
    (SEAElkiesCheckedWork.compute csharp p a b ell kernel).cost ≤ checkedPrice p a b level :=
  (SEAElkiesCheckedWork.complete_cost csharp p a b ell kernel).trans
    (checked_bound csharp p a b ell kernel bounded level width selected)

theorem field_inverse_mono (p bits modulusCap bitsCap : Nat) (modulus : p ≤ modulusCap) (height : bits ≤ bitsCap) :
    SEAFieldInverseWork.budget p bits ≤ SEAFieldInverseWork.budget modulusCap bitsCap := by
  have indices := Nat.size_le_size modulus
  unfold SEAFieldInverseWork.budget SEAFieldScalarWork.normalizeBudget
    EuclidInverseWork.budget EuclidInverseWork.roundBudget
  gcongr

theorem trace_mono (p ell level : Nat) (selected : ell ≤ level) :
    SEAElkiesTraceFinishWork.budget p ell ≤ SEAElkiesTraceFinishWork.budget p level := by
  have indices := Nat.size_le_size selected
  have inverted := field_inverse_mono ell ell.size level level.size selected indices
  unfold SEAElkiesTraceFinishWork.budget SEAElkiesTraceFinishWork.unitBudget
    SEAElkiesTraceFinishWork.rawBits SEAFieldScalarWork.normalizeBudget
  gcongr

def attemptPrice (p : Nat) (a b : Int) (level : Nat) : Nat :=
  checkedPrice p a b level+SEAElkiesTraceFinishWork.budget p level+7

theorem attempt_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell level : Nat)
    (selected : ell ≤ level) :
    SEAElkiesCheckedAttemptWork.budget csharp p a b ell ≤ attemptPrice p a b level := by
  have bounded := SEAElkiesKernelPriceInputs.appended_bound p (Fact.out : Nat.Prime p).pos
    (SEAElkiesKernelPriceInputs.pricingLow p (SEAKernelConstructionPrograms.degree ell))
    (SEAElkiesKernelPriceInputs.pricing_bounded p (SEAKernelConstructionPrograms.degree ell))
  have width : (SEAElkiesKernelPriceInputs.pricingKernel p (SEAKernelConstructionPrograms.degree ell)).length ≤ level+1 := by
    rw [SEAElkiesKernelPriceInputs.pricing_kernel_length]
    unfold SEAKernelConstructionPrograms.degree SEACoefficientIndices.degree
    omega
  have checked := checked_bound csharp p a b ell _ bounded level width selected
  have trace := trace_mono p ell level selected
  unfold SEAElkiesCheckedAttemptWork.budget SEAElkiesCheckedKernelEnvelope.budget attemptPrice
  dsimp only [SEAElkiesKernelPriceInputs.pricingKernel] at checked ⊢
  omega

theorem attempt_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell level : Nat)
    (root : Int) (target : Int×Int×Int) (kernel : List Int)
    (built : (SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2).value=some kernel)
    (selected : ell ≤ level) :
    (SEAElkiesCheckedAttemptWork.compute csharp p a b ell root target kernel).work ≤ attemptPrice p a b level :=
  (SEAElkiesCheckedAttemptWork.complete_cost csharp p a b ell root target kernel built).trans
    (attempt_bound csharp p a b ell level selected)

def regularPrice (csharp : Bool) (p : Nat) (a b : Int) (level verification : Nat) : Nat :=
  CurveRegularProposalInputPrices.proposalPrice csharp p level verification a b p.size+
    CurveKernelOriginalInputBounds.price p a b level+CurveVeluInputPrices.price p a b level+
    attemptPrice p a b level+4

theorem regular_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell level verification : Nat)
    (integerRelation : Bool) (positive : 0 < ell) (selected : ell ≤ level) :
    SEAElkiesRegularAttemptWork.budget csharp p ell a b integerRelation verification ≤ regularPrice csharp p a b level verification := by
  have before := CurveRegularProposalInputPrices.attempt_budget_bound csharp p ell level verification a b integerRelation positive selected
  have checked := attempt_bound csharp p a b ell level selected
  unfold regularPrice
  omega

theorem selected_regular_bound {p : Nat} [Fact (Nat.Prime p)]
    (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp = true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEAElkiesRegularAttemptWork.budget config.csharp p step.ell config.a config.b config.integerRelation config.verification ≤
      regularPrice config.csharp p config.a config.b (CurveAuxiliarySharpProduct.bound p) config.verification := by
  have three := CurveGeneratorGeneratedJoin.auxiliary_three step
  exact regular_bound config.csharp p config.a config.b step.ell _ config.verification config.integerRelation
    (by omega) (CurveAuxiliarySharpGenerated.sea_bound config room step member)

end Cryptopals.CurveCheckedAttemptInputPrices
