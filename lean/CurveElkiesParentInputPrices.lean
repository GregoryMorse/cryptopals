import CurveCheckedAttemptInputPrices
import CurveRootPrefixInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Complete original-input Elkies parent price. The fixed root-prefix
contract derives at most two attempted roots; each full regular attempt
includes rejected work, checked membership and trace finishing. -/
namespace Cryptopals.CurveElkiesParentInputPrices

open SEAEtaNewtonLayout

noncomputable def parentPrice (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (level verification : Nat) : Nat :=
  CurveRootPrefixInputPrices.rootPrefixPrice csharp p level verification a b+
    2*(CurveCheckedAttemptInputPrices.regularPrice csharp p a b level verification+3)+5

theorem budget_bound (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (selected : ell ≤ level) :
    SEAElkiesParentLoopWork.budget csharp p ell a b integerRelation verification route ≤
      parentPrice csharp p a b level verification := by
  have roots := CurveRootPrefixInputPrices.budget_bound csharp p ell level verification a b integerRelation route positive selected
  have attempt := CurveCheckedAttemptInputPrices.regular_bound csharp p a b ell level verification integerRelation positive selected
  unfold SEAElkiesParentLoopWork.budget parentPrice
  omega

theorem complete_cost (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (selected : ell ≤ level) :
    (SEAElkiesParentLoopWork.compute csharp p ell a b integerRelation verification route).work ≤
      parentPrice csharp p a b level verification :=
  (SEAElkiesParentLoopWork.complete_cost csharp p ell a b integerRelation verification route).trans
    (budget_bound csharp p ell level verification a b integerRelation route positive selected)

theorem selected_parent_bound {p : Nat} [Fact (Nat.Prime p)]
    (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp = true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEAElkiesParentLoopWork.budget config.csharp p step.ell config.a config.b config.integerRelation config.verification config.route ≤
      parentPrice config.csharp p config.a config.b (CurveAuxiliarySharpProduct.bound p) config.verification := by
  have three := CurveGeneratorGeneratedJoin.auxiliary_three step
  exact budget_bound config.csharp p step.ell _ config.verification config.a config.b config.integerRelation config.route
    (by omega) (CurveAuxiliarySharpGenerated.sea_bound config room step member)

end Cryptopals.CurveElkiesParentInputPrices
