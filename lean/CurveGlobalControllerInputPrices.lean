import CurveGlobalLeafInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Global controller prices in original field/coefficient inputs and
public settings. Manual square-root reports disappear by their proved
exact values; retained-state bounds and the actual schedule already pay
every cache/table/CRT call. Per-auxiliary leaves are fully substituted. -/
namespace Cryptopals.CurveGlobalControllerInputPrices

open CurveAuxiliaryAdministrationPrice

def preludePrice (host : Bool) (p : Nat) : Nat :=
  SchoofCounterRootPolicyWork.rootBudget ⟨host,false,true⟩ (p.size+3)+
    SchoofCounterRootPolicyWork.constructionBudget (p.size+3)+4

def resolvePrice (p limit : Nat) : Nat :=
  SEAUniformResolvePrices.price p (CurveAuxiliaryGeneratedBounds.count p) (SchoofOddSelectorPublic.curveCutoff p)
    (2*p.sqrt+2) limit (min p p.size)

def finishPrice (p : Nat) : Nat :=
  SEAUniformFinishPrices.finishPrice p p.sqrt (CurveAuxiliaryGeneratedBounds.count p)
    (SchoofOddSelectorPublic.curveCutoff p) (2*p.sqrt+1).size

def transitionPrice (p limit : Nat) : Nat :=
  overhead (CurveAuxiliaryGeneratedBounds.count p) (SchoofOddSelectorPublic.curveCutoff p)+
    resolvePrice p limit+counterPrice p (CurveAuxiliaryGeneratedBounds.count p) limit+9

def refinementPrice (verified : Bool) (p limit : Nat) : Nat :=
  cachePrice verified (CurveAuxiliaryGeneratedBounds.count p) (SchoofOddSelectorPublic.curveCutoff p)+
    2*readPrice (CurveAuxiliaryGeneratedBounds.count p)+
    slotPrice (CurveAuxiliaryGeneratedBounds.count p) (SchoofOddSelectorPublic.curveCutoff p)+
    refinementCounterPrice (CurveAuxiliaryGeneratedBounds.count p)+resolvePrice p limit+
    counterPrice p (CurveAuxiliaryGeneratedBounds.count p) limit+finishPrice p+25

noncomputable def controllerPrice (host verified : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (limit verification : Nat) : Nat :=
  preludePrice host p+SEAPointPreparationEntry.budget host p a b limit+
    CurveGlobalLeafInputPrices.seaPrice host verified p a b verification+
    CurveAuxiliaryGeneratedBounds.count p*(transitionPrice p limit+refinementPrice verified p limit)+
    pendingPrice (CurveAuxiliaryGeneratedBounds.count p) (SchoofOddSelectorPublic.curveCutoff p)+
    2*finishPrice p+resolvePrice p limit+17

variable {p : Nat} [Fact (Nat.Prime p)]

theorem prelude_exact (config : SEAObservationStepContext.Configuration p) :
    SEAControllerCollectionEntry.preludeBudget config=preludePrice config.csharp p := rfl

theorem resolve_exact (config : SEAObservationStepContext.Configuration p) (limit : Nat) :
    CurveAuxiliarySeaPrice.resolvePrice config limit=resolvePrice p limit := by
  unfold CurveAuxiliarySeaPrice.resolvePrice resolvePrice
  rw [SEAControllerCollectionEntry.root_exact]

theorem finish_exact (config : SEAObservationStepContext.Configuration p) :
    CurveAuxiliarySeaPrice.finishPrice config=finishPrice p := by
  unfold CurveAuxiliarySeaPrice.finishPrice finishPrice
  rw [SEAControllerCollectionEntry.root_exact]

theorem transition_exact (config : SEAObservationStepContext.Configuration p) (limit : Nat) :
    CurveAuxiliarySeaPrice.transitionCommon config limit=transitionPrice p limit := by
  unfold CurveAuxiliarySeaPrice.transitionCommon transitionPrice
  rw [resolve_exact]

theorem refinement_exact (config : SEAObservationStepContext.Configuration p) (limit : Nat) :
    CurveAuxiliarySeaPrice.refinementCommon config limit=refinementPrice config.verifyObservations p limit := by
  unfold CurveAuxiliarySeaPrice.refinementCommon refinementPrice
  rw [resolve_exact, finish_exact]

theorem controller_bound (config : SEAObservationStepContext.Configuration p) (limit : Nat)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    CurveAuxiliarySeaPrice.budget config limit ≤ controllerPrice config.csharp config.verifyObservations p config.a config.b limit config.verification := by
  have leaves := CurveGlobalLeafInputPrices.sea_sum_bound config room
  unfold CurveAuxiliarySeaPrice.budget controllerPrice
  rw [prelude_exact, transition_exact, refinement_exact, finish_exact, resolve_exact]
  omega

theorem complete_controller_cost (config : SEAObservationStepContext.Configuration p) (limit : Nat)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).work+
      (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).retained ≤
      controllerPrice config.csharp config.verifyObservations p config.a config.b limit config.verification :=
  (CurveAuxiliarySeaPrice.complete_cost config limit room).trans (controller_bound config limit room)

theorem controller_order_with_price (config : SEAObservationStepContext.Configuration p) (limit : Nat)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    (∃ value, (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).result=.ok value ∧
      value.1=(Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int)) ∧
    (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).work+
      (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).retained ≤
      controllerPrice config.csharp config.verifyObservations p config.a config.b limit config.verification :=
  ⟨(CurveAuxiliarySeaPrice.actual_order_with_budget config limit room).1, complete_controller_cost config limit room⟩

def classicalTarget (elementary : Bool) (p : Nat) : Nat := if elementary then p else 2*p.sqrt+2

def classicalExtraPrice (host elementary oddOnly : Bool) (p : Nat) : Nat :=
  if oddOnly then SchoofOddSelectorWork.budget host p (classicalTarget elementary p) (SchoofOddSelectorPublic.curveCutoff p)
  else SchoofGeneratedSearchPrice.budget host (classicalTarget elementary p) (SchoofOddSelectorPublic.curveCutoff p)

def classicalPrice (host elementary oddOnly : Bool) (p height : Nat) : Nat :=
  SchoofCounterRootPolicyWork.beginBudget ⟨host,elementary,oddOnly⟩ height+
    CurveAuxiliarySelectionPrice.uniformBudget p (classicalTarget elementary p) oddOnly
      (CurveAuxiliaryGeneratedBounds.count p) 1 0 (CurveAuxiliaryClassicalPrice.inputWidth p)+
    CurveGlobalLeafInputPrices.classicalPrice p height+
    CurveAuxiliaryCrtPrice.uniformBudget (CurveAuxiliaryGeneratedBounds.count p) 1 (CurveAuxiliaryGeneratedBounds.width p)+
    SchoofCounterRootPolicyWork.finishBudget ⟨host,elementary,oddOnly⟩ height+
    SchoofCrtRecoveryWork.finishBudget (1+CurveAuxiliaryGeneratedBounds.count p*CurveAuxiliaryGeneratedBounds.width p) (height+3) (height+3)+
    SchoofCounterBoundaryWork.orderBudget height+classicalExtraPrice host elementary oddOnly p+27

theorem classical_target_exact {height : Nat} (config : SchoofCounterSelectedWork.Configuration p height) :
    SchoofCounterGeneratedCandidates.bound config=classicalTarget config.elementary p := by
  unfold SchoofCounterGeneratedCandidates.bound classicalTarget
  rw [SchoofCounterRootPolicyWork.begin_bound]
  rfl

theorem classical_extra_exact {height : Nat} (config : SchoofCounterSelectedWork.Configuration p height) :
    SchoofCounterGeneratedCore.extraBudget config=classicalExtraPrice config.curve.csharp config.elementary config.oddOnly p := by
  unfold SchoofCounterGeneratedCore.extraBudget classicalExtraPrice
  rw [classical_target_exact]

theorem classical_bound {height : Nat} (config : SchoofCounterSelectedWork.Configuration p height)
    [(QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).IsElliptic]
    (room : CurveAuxiliaryGeneratedBounds.Room config) :
    CurveAuxiliaryClassicalPrice.budget config room ≤ classicalPrice config.curve.csharp config.elementary config.oddOnly p height := by
  have residues := CurveGlobalLeafInputPrices.classical_sum_bound config room
  unfold CurveAuxiliaryClassicalPrice.budget classicalPrice
  rw [classical_target_exact, classical_extra_exact]
  dsimp only [SchoofCounterSelectedWork.policy]
  omega

theorem complete_classical_cost {height : Nat} (config : SchoofCounterSelectedWork.Configuration p height)
    [(QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).IsElliptic]
    (room : CurveAuxiliaryGeneratedBounds.Room config) :
    (SchoofCounterGeneratedCore.count config room).work+(SchoofCounterGeneratedCore.count config room).retained ≤
      classicalPrice config.curve.csharp config.elementary config.oddOnly p height :=
  (CurveAuxiliaryClassicalPrice.complete_cost config room).trans (classical_bound config room)

theorem classical_order_with_price {height : Nat} (config : SchoofCounterSelectedWork.Configuration p height)
    [(QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).IsElliptic]
    (room : CurveAuxiliaryGeneratedBounds.Room config) :
    (SchoofCounterGeneratedCore.count config room).result=some (Nat.card
      (QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).Point : Int) ∧
    (SchoofCounterGeneratedCore.count config room).work+(SchoofCounterGeneratedCore.count config room).retained ≤
      classicalPrice config.curve.csharp config.elementary config.oddOnly p height :=
  ⟨(CurveAuxiliaryClassicalPrice.actual_order_with_budget config room).1, complete_classical_cost config room⟩

end Cryptopals.CurveGlobalControllerInputPrices
