import CurveGlobalControllerInputPrices
import CurveAuxiliaryOriginalPrices

set_option autoImplicit false
set_option Elab.async false

/-! Complete original-entry finite prices. Every price argument is an
original integer/field input or public policy/limit; neither admission
success nor an executed selector/state supplies a price. Rejected and
sampler-aborted entries remain covered. Field primality is a domain. -/
namespace Cryptopals.CurveOriginalFinitePrices

def classicalPrice (host elementary oddOnly : Bool) (p height rounds cap : Nat) : Nat :=
  SchoofClassicalAdmissionWork.budget height p rounds cap+
    CurveGlobalControllerInputPrices.classicalPrice host elementary oddOnly p height+3

noncomputable def seaPrice (host verified : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (raw : Option Int) (verification rounds cap : Nat) : Nat :=
  SEAObservationEntryWork.budget p a b raw rounds cap+
    SchoofOddSelectorWork.budget host p (2*p.sqrt+2) (SchoofOddSelectorPublic.curveCutoff p)+
    CurveGlobalControllerInputPrices.controllerPrice host verified p a b
      (SEAControllerOriginalEntry.limit (p := p) raw) verification+8

attribute [local irreducible] CurveAuxiliaryClassicalPrice.budget CurveGlobalControllerInputPrices.classicalPrice
  CurveGlobalControllerInputPrices.controllerPrice

variable {p height : Nat} [Fact (Nat.Prime p)]

theorem classical_bound (input : SchoofCheckedCounterWork.Input p height)
    (supported : SchoofOriginalGeneratedEntry.Supported input) (rounds cap : Nat) :
    CurveAuxiliaryOriginalPrices.classicalBudget input supported rounds cap ≤
      classicalPrice input.csharp input.elementary input.oddOnly p height rounds cap := by
  by_cases valid : SchoofCurveGuardWork.accepts p input.a input.b=true
  · let := SchoofCheckedCounterWork.configuration_elliptic input valid
    have core := CurveGlobalControllerInputPrices.classical_bound (SchoofCheckedCounterWork.configuration input valid)
      (SchoofOriginalGeneratedEntry.selector_room input supported)
    simp only [CurveAuxiliaryOriginalPrices.classicalBudget,classicalPrice,valid,↓reduceDIte]
    exact Nat.add_le_add_left (Nat.add_le_add_right core 3) _
  · simp only [CurveAuxiliaryOriginalPrices.classicalBudget,classicalPrice,valid,Bool.false_eq_true,↓reduceDIte]
    omega

theorem classical_complete_cost (input : SchoofCheckedCounterWork.Input p height)
    (supported : SchoofOriginalGeneratedEntry.Supported input) (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3)) :
    (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).work+
      (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).retained ≤
      classicalPrice input.csharp input.elementary input.oddOnly p height rounds cap :=
  (CurveAuxiliaryOriginalPrices.classical_complete_cost input supported rounds cap tables wordWidth).trans
    (classical_bound input supported rounds cap)

theorem classical_order_with_price (input : SchoofCheckedCounterWork.Input p height)
    (supported : SchoofOriginalGeneratedEntry.Supported input) (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (accepted : (SchoofClassicalAdmissionWork.compute input.csharp p input.a input.b rounds cap tables).accepted=true) :
    (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).result=some (Nat.card
      (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) ∧
    (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).work+
      (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).retained ≤
      classicalPrice input.csharp input.elementary input.oddOnly p height rounds cap :=
  ⟨SchoofOriginalGeneratedEntry.accepted_order input supported rounds cap tables accepted,
    classical_complete_cost input supported rounds cap tables wordWidth⟩

theorem sea_generated_bound (config : SEAObservationStepContext.Configuration p) (raw : Option Int) (rounds cap : Nat)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    CurveAuxiliaryOriginalPrices.seaGeneratedBudget config raw rounds cap ≤
      seaPrice config.csharp config.verifyObservations p config.a config.b raw config.verification rounds cap := by
  have core := CurveGlobalControllerInputPrices.controller_bound config (SEAControllerOriginalEntry.limit (p := p) raw) room
  have target : SEAControllerGeneratedEntry.target config=2*p.sqrt+2 := by
    unfold SEAControllerGeneratedEntry.target
    rw [SEAControllerCollectionEntry.root_exact]
  unfold CurveAuxiliaryOriginalPrices.seaGeneratedBudget seaPrice
  rw [target]
  omega

theorem sea_bound (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap : Nat)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    CurveAuxiliaryOriginalPrices.seaBudget (p := p) input raw rounds cap ≤
      seaPrice input.csharp input.verifyObservations p input.a input.b raw input.verification rounds cap := by
  by_cases valid : SEAOriginalGeneratedEntry.Valid (p := p) input
  · have bound := sea_generated_bound (SEAOriginalGeneratedEntry.configuration input valid) raw rounds cap
      (CurveCounterEntryDomains.selector_room input.csharp p raw supported)
    simpa only [CurveAuxiliaryOriginalPrices.seaBudget,SEAOriginalGeneratedEntry.Valid,valid,↓reduceDIte,SEAOriginalGeneratedEntry.configuration] using bound
  · simp only [CurveAuxiliaryOriginalPrices.seaBudget,SEAOriginalGeneratedEntry.Valid,valid,↓reduceDIte,seaPrice]
    omega

theorem sea_complete_cost (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).work+
      (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).retained ≤
      seaPrice input.csharp input.verifyObservations p input.a input.b raw input.verification rounds cap :=
  (CurveAuxiliaryOriginalPrices.sea_complete_cost input raw rounds cap tables wordWidth supported).trans
    (sea_bound input raw rounds cap supported)

theorem sea_order_with_price (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (accepted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted=true)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    (∃ value, (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).result=.ok value ∧
      value.1=(Nat.card (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int)) ∧
    (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).work+
      (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).retained ≤
      seaPrice input.csharp input.verifyObservations p input.a input.b raw input.verification rounds cap :=
  ⟨SEAOriginalGeneratedEntry.accepted_completes input raw rounds cap tables accepted supported,
    sea_complete_cost input raw rounds cap tables wordWidth supported⟩

end Cryptopals.CurveOriginalFinitePrices
