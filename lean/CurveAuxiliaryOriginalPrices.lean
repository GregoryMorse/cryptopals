import CurveAuxiliaryClassicalPrice
import CurveAuxiliarySeaPrice

set_option autoImplicit false
set_option Elab.async false

/-! The auxiliary-normalized prices at both original raw-input entries.
Admission, sampling rejection and selector guards keep their original
source prices. No successful admission or favorable prime array is assumed. -/
namespace Cryptopals.CurveAuxiliaryOriginalPrices

variable {p height : Nat} [Fact (Nat.Prime p)]

noncomputable def classicalBudget (input : SchoofCheckedCounterWork.Input p height)
    (supported : SchoofOriginalGeneratedEntry.Supported input) (rounds cap : Nat) : Nat :=
  SchoofClassicalAdmissionWork.budget height p rounds cap+
    if valid : SchoofCurveGuardWork.accepts p input.a input.b = true then
      let := SchoofCheckedCounterWork.configuration_elliptic input valid
      CurveAuxiliaryClassicalPrice.budget (SchoofCheckedCounterWork.configuration input valid)
        (SchoofOriginalGeneratedEntry.selector_room input supported)+3
    else 1

theorem classical_budget_bound (input : SchoofCheckedCounterWork.Input p height)
    (supported : SchoofOriginalGeneratedEntry.Supported input) (rounds cap : Nat) :
    SchoofOriginalGeneratedEntry.budget input supported rounds cap ≤ classicalBudget input supported rounds cap := by
  by_cases valid : SchoofCurveGuardWork.accepts p input.a input.b = true
  · let := SchoofCheckedCounterWork.configuration_elliptic input valid
    have bound := CurveAuxiliaryClassicalPrice.generated_budget_bound (SchoofCheckedCounterWork.configuration input valid)
      (SchoofOriginalGeneratedEntry.selector_room input supported)
    simp only [SchoofOriginalGeneratedEntry.budget,classicalBudget,valid,↓reduceDIte]
    exact Nat.add_le_add_left (Nat.add_le_add_right bound 3) _
  · simp only [SchoofOriginalGeneratedEntry.budget,classicalBudget,valid,Bool.false_eq_true,↓reduceDIte,le_refl]

theorem classical_complete_cost (input : SchoofCheckedCounterWork.Input p height)
    (supported : SchoofOriginalGeneratedEntry.Supported input) (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3)) :
    (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).work+
      (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).retained ≤ classicalBudget input supported rounds cap :=
  (SchoofOriginalGeneratedEntry.complete_cost input supported rounds cap tables wordWidth).trans
    (classical_budget_bound input supported rounds cap)

theorem classical_accepted_order_with_budget (input : SchoofCheckedCounterWork.Input p height)
    (supported : SchoofOriginalGeneratedEntry.Supported input) (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3))
    (accepted : (SchoofClassicalAdmissionWork.compute input.csharp p input.a input.b rounds cap tables).accepted = true) :
    (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).result = some (Nat.card
      (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) ∧
    (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).work+
      (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).retained ≤ classicalBudget input supported rounds cap :=
  ⟨SchoofOriginalGeneratedEntry.accepted_order input supported rounds cap tables accepted,
    classical_complete_cost input supported rounds cap tables wordWidth⟩

noncomputable def seaGeneratedBudget (config : SEAObservationStepContext.Configuration p) (raw : Option Int) (rounds cap : Nat) : Nat :=
  SEAObservationEntryWork.budget p config.a config.b raw rounds cap+
    SchoofOddSelectorWork.budget config.csharp p (SEAControllerGeneratedEntry.target config) (SchoofOddSelectorPublic.curveCutoff p)+
    CurveAuxiliarySeaPrice.budget config (SEAControllerOriginalEntry.limit (p := p) raw)+8

theorem sea_generated_budget_bound (config : SEAObservationStepContext.Configuration p) (raw : Option Int) (rounds cap : Nat)
    (room : config.csharp = true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEAControllerGeneratedEntry.budget config raw rounds cap ≤ seaGeneratedBudget config raw rounds cap := by
  have bound := CurveAuxiliarySeaPrice.controller_budget_bound config (SEAControllerOriginalEntry.limit (p := p) raw) room
  unfold SEAControllerGeneratedEntry.budget seaGeneratedBudget
  omega

noncomputable def seaBudget (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap : Nat) : Nat :=
  if valid : SEAOriginalGeneratedEntry.Valid (p := p) input then
    seaGeneratedBudget (SEAOriginalGeneratedEntry.configuration input valid) raw rounds cap
  else SEAObservationEntryWork.budget p input.a input.b raw rounds cap+1

theorem sea_budget_bound (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap : Nat)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    SEAOriginalGeneratedEntry.budget (p := p) input raw rounds cap ≤ seaBudget (p := p) input raw rounds cap := by
  by_cases valid : SEAOriginalGeneratedEntry.Valid (p := p) input
  · have bound := sea_generated_budget_bound (SEAOriginalGeneratedEntry.configuration input valid) raw rounds cap
      (CurveCounterEntryDomains.selector_room input.csharp p raw supported)
    simpa only [SEAOriginalGeneratedEntry.budget,seaBudget,SEAOriginalGeneratedEntry.Valid,valid,↓reduceDIte] using bound
  · simp only [SEAOriginalGeneratedEntry.budget,seaBudget,SEAOriginalGeneratedEntry.Valid] at valid ⊢
    simp only [valid,Bool.false_eq_true,↓reduceDIte,le_refl]

theorem sea_complete_cost (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3))
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).work+
      (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).retained ≤ seaBudget (p := p) input raw rounds cap :=
  (SEAOriginalGeneratedEntry.complete_cost input raw rounds cap tables wordWidth supported).trans
    (sea_budget_bound input raw rounds cap supported)

theorem sea_accepted_order_with_budget (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3))
    (accepted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted = true)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    (∃ value, (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).result = .ok value ∧
      value.1 = (Nat.card (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int)) ∧
    (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).work+
      (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).retained ≤ seaBudget (p := p) input raw rounds cap :=
  ⟨SEAOriginalGeneratedEntry.accepted_completes input raw rounds cap tables accepted supported,
    sea_complete_cost input raw rounds cap tables wordWidth supported⟩

end Cryptopals.CurveAuxiliaryOriginalPrices
