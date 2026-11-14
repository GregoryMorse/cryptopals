import CurveAuxiliaryAdministrationPrice
import SEAOriginalGeneratedEntry

set_option autoImplicit false
set_option Elab.async false

/-! Original-field auxiliary envelopes in the complete SEA controller.
Only the actual generated per-auxiliary mathematical leaf prices remain
for R9.2. Rejected/deferred work and both verification policies are paid. -/
namespace Cryptopals.CurveAuxiliarySeaPrice

open CurveAuxiliaryGeneratedBounds
open CurveAuxiliaryAdministrationPrice
open SchoofOddSelectorPublic (curveCutoff)

variable {p : Nat} [Fact (Nat.Prime p)]

def resolvePrice (config : SEAObservationStepContext.Configuration p) (limit : Nat) : Nat :=
  SEAUniformResolvePrices.price p (count p) (curveCutoff p)
    (2*(SEAControllerCollectionEntry.root config).value+2) limit (min p p.size)

def finishPrice (config : SEAObservationStepContext.Configuration p) : Nat :=
  SEAUniformFinishPrices.finishPrice p (SEAControllerCollectionEntry.root config).value (count p)
    (curveCutoff p) (2*(SEAControllerCollectionEntry.root config).value+1).size

def transitionCommon (config : SEAObservationStepContext.Configuration p) (limit : Nat) : Nat :=
  overhead (count p) (curveCutoff p)+resolvePrice config limit+counterPrice p (count p) limit+9

def refinementCommon (config : SEAObservationStepContext.Configuration p) (limit : Nat) : Nat :=
  cachePrice config.verifyObservations (count p) (curveCutoff p)+2*readPrice (count p)+
    slotPrice (count p) (curveCutoff p)+refinementCounterPrice (count p)+resolvePrice config limit+
    counterPrice p (count p) limit+finishPrice config+25

noncomputable def leafSum (config : SEAObservationStepContext.Configuration p) : Nat :=
  ((SEAControllerGeneratedEntry.selected config).map
    (fun step => SEAObservationStepWork.budget config step+refinementLeaf config step)).sum

noncomputable def budget (config : SEAObservationStepContext.Configuration p) (limit : Nat) : Nat :=
  SEAControllerCollectionEntry.preludeBudget config+
    SEAPointPreparationEntry.budget config.csharp p config.a config.b limit+leafSum config+
    count p*(transitionCommon config limit+refinementCommon config limit)+
    pendingPrice (count p) (curveCutoff p)+2*finishPrice config+resolvePrice config limit+17

attribute [local irreducible] SEAObservationStepWork.budget SEAObservationStepContext.exactBudget
  refinementLeaf

theorem resolve_bound (config : SEAObservationStepContext.Configuration p) (limit : Nat)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    SEAUniformControllerCalls.resolvePrice config (SEAControllerGeneratedEntry.selected config) limit ≤ resolvePrice config limit :=
  CurveAuxiliaryResolvePrices.resolve_mono _ _ _ _ _ _ _ _ (sea_count config room) (sea_maximum config room)

theorem finish_bound (config : SEAObservationStepContext.Configuration p)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    SEAUniformControllerCalls.finishPrice config (SEAControllerGeneratedEntry.selected config) ≤ finishPrice config :=
  CurveAuxiliaryScalarPrices.finish_mono _ _ _ _ _ _ _ _ (sea_count config room) (sea_maximum config room) (Nat.le_refl _)

theorem transition_bound (config : SEAObservationStepContext.Configuration p) (limit : Nat) (step : SchoofPrimeResidue.Auxiliary p)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    SEAUniformControllerCalls.transitionPrice config (SEAControllerGeneratedEntry.selected config) step limit+3 ≤
      SEAObservationStepWork.budget config step+transitionCommon config limit := by
  have advance := advance_bound config step _ _ _ (sea_count config room) (sea_maximum config room)
  have resolve := resolve_bound config limit room
  have counter := counter_bound (SEAControllerGeneratedEntry.selected config) (count p) limit (sea_count config room)
  unfold SEAUniformControllerCalls.transitionPrice transitionCommon
  omega

theorem refinement_bound (config : SEAObservationStepContext.Configuration p) (limit : Nat) (step : SchoofPrimeResidue.Auxiliary p)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    SEAControllerRefinementTotalWork.unit config (SEAControllerGeneratedEntry.selected config) limit step ≤
      refinementLeaf config step+refinementCommon config limit := by
  have residue := residue_bound config step _ _ _ (sea_count config room) (sea_maximum config room)
  have read := read_bound (SEAControllerGeneratedEntry.selected config) (count p) (sea_count config room)
  have slot := slot_bound (SEAControllerGeneratedEntry.selected config) _ _ (sea_count config room) (sea_maximum config room)
  have refinementCounter := refinement_counter_bound (SEAControllerGeneratedEntry.selected config) _ (sea_count config room)
  have resolve := resolve_bound config limit room
  have counter := counter_bound (SEAControllerGeneratedEntry.selected config) (count p) limit (sea_count config room)
  have finish := finish_bound config room
  unfold SEAControllerRefinementTotalWork.unit SEAUniformControllerCalls.refinementPrice refinementCommon
  omega

theorem summed_prices (values : List (SchoofPrimeResidue.Auxiliary p))
    (first second left right : SchoofPrimeResidue.Auxiliary p → Nat) (a b count : Nat)
    (within : values.length ≤ count) (hf : ∀ step, first step ≤ left step+a) (hs : ∀ step, second step ≤ right step+b) :
    (values.map first).sum+(values.map second).sum ≤
      (values.map (fun step => left step+right step)).sum+count*(a+b) := by
  have exactCount : (values.map first).sum+(values.map second).sum ≤
      (values.map (fun step => left step+right step)).sum+values.length*(a+b) := by
    clear within count
    induction values with
    | nil => simp only [List.map_nil,List.sum_nil,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
    | cons step rest ih =>
        have first := hf step
        have second := hs step
        simp only [List.map_cons,List.sum_cons,List.length_cons,Nat.add_mul,Nat.one_mul]
        omega
  exact exactCount.trans (Nat.add_le_add_left (Nat.mul_le_mul_right _ within) _)

theorem controller_budget_bound (config : SEAObservationStepContext.Configuration p) (limit : Nat)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    SEAControllerTotalWork.budget config (SEAControllerGeneratedEntry.selected config) limit ≤ budget config limit := by
  have summed := summed_prices (SEAControllerGeneratedEntry.selected config)
    (fun step => SEAUniformControllerCalls.transitionPrice config (SEAControllerGeneratedEntry.selected config) step limit+3)
    (SEAControllerRefinementTotalWork.unit config (SEAControllerGeneratedEntry.selected config) limit)
    (SEAObservationStepWork.budget config) (refinementLeaf config)
    (transitionCommon config limit) (refinementCommon config limit) (count p)
    (sea_count config room) (fun step => transition_bound config limit step room) (fun step => refinement_bound config limit step room)
  have pending := pending_bound (SEAControllerGeneratedEntry.selected config) _ _ (sea_count config room) (sea_maximum config room)
  have finish := finish_bound config room
  have resolve := resolve_bound config limit room
  unfold SEAControllerTotalWork.budget SEAControllerCollectionTotalWork.budget SEAControllerCollectionTotalWork.rowsBudget
    SEAControllerRefinementTotalWork.budget SEAUniformControllerCalls.tailPrice budget leafSum
  omega

theorem complete_cost (config : SEAObservationStepContext.Configuration p) (limit : Nat)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).work+
      (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).retained ≤ budget config limit := by
  obtain ⟨ready,wide⟩ := SEAControllerGeneratedEntry.ready_wide config room
  exact (SEAControllerTotalWork.complete_cost config limit _ ready wide).trans (controller_budget_bound config limit room)

theorem actual_order_with_budget (config : SEAObservationStepContext.Configuration p) (limit : Nat)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    (∃ value, (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).result = .ok value ∧
      value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int)) ∧
    (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).work+
      (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).retained ≤ budget config limit := by
  obtain ⟨ready,wide⟩ := SEAControllerGeneratedEntry.ready_wide config room
  exact ⟨SEAControllerCompletionMeaning.completes config limit _ ready wide, complete_cost config limit room⟩

end Cryptopals.CurveAuxiliarySeaPrice
