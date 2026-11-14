import SEAControllerGeneratedEntry
import CurveCounterEntryDomains

set_option autoImplicit false
set_option Elab.async false

/-! Public raw-input SEA entry. Configuration construction is a proof
branch, not a second executed curve test. The inner original entry owns
the once-only actual guard and predicate cost. Invalid curves require no
geometric instance, ready prefix or supplied controller state. -/
namespace Cryptopals.SEAOriginalGeneratedEntry

open SEAEtaNewtonLayout

structure Input where
  csharp : Bool
  a : Int
  b : Int
  integerRelation : Bool
  verification : Nat
  route : Route
  verifyObservations : Bool

variable {p : Nat} [Fact (Nat.Prime p)]

abbrev Valid (input : Input) : Prop := (SEAObservationCurveEntry.compute input.csharp p input.a input.b).accepted=true

def configuration (input : Input) (valid : Valid (p := p) input) : SEAObservationStepContext.Configuration p :=
  ⟨input.csharp,input.a,input.b,valid,input.integerRelation,input.verification,input.route,input.verifyObservations⟩

noncomputable def compute (input : Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) : SEAControllerGeneratedEntry.Report :=
  if valid : Valid (p := p) input then
    SEAControllerGeneratedEntry.compute (configuration input valid) raw rounds cap tables
  else
    let entry := SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables
    ⟨entry,none,none,.error (),entry.work+1,0⟩

noncomputable def budget (input : Input) (raw : Option Int) (rounds cap : Nat) : Nat :=
  if valid : Valid (p := p) input then
    SEAControllerGeneratedEntry.budget (configuration input valid) raw rounds cap
  else SEAObservationEntryWork.budget p input.a input.b raw rounds cap+1

attribute [local irreducible] SEAObservationEntryWork.compute SEAObservationEntryWork.budget
  SEAControllerGeneratedEntry.compute SEAControllerGeneratedEntry.budget

theorem invalid_no_selection (input : Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (invalid : ¬Valid (p := p) input) :
    (compute (p := p) input raw rounds cap tables).selector=none ∧
      (compute (p := p) input raw rounds cap tables).core=none ∧
      (compute (p := p) input raw rounds cap tables).result=.error () ∧
      (compute (p := p) input raw rounds cap tables).work=
        (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).work+1 := by
  simp only [compute,invalid,↓reduceDIte,and_self]

theorem rejected_no_selection (input : Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (rejected : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted=false) :
    (compute (p := p) input raw rounds cap tables).selector=none ∧
      (compute (p := p) input raw rounds cap tables).core=none ∧
      (compute (p := p) input raw rounds cap tables).result=.error () ∧
      (compute (p := p) input raw rounds cap tables).work=
        (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).work+1 := by
  by_cases valid : Valid (p := p) input
  · simpa only [compute,Valid,valid,↓reduceDIte,configuration] using
      SEAControllerGeneratedEntry.rejected_no_selection (configuration input valid) raw rounds cap tables rejected
  · exact invalid_no_selection input raw rounds cap tables valid

theorem complete_cost (input : Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    (compute (p := p) input raw rounds cap tables).work+(compute (p := p) input raw rounds cap tables).retained≤
      budget (p := p) input raw rounds cap := by
  by_cases valid : Valid (p := p) input
  · simpa only [compute,budget,Valid,valid,↓reduceDIte,configuration] using
      SEAControllerGeneratedEntry.complete_cost (configuration input valid) raw rounds cap tables wordWidth
        (CurveCounterEntryDomains.selector_room input.csharp p raw supported)
  · have entry := SEAObservationEntryWork.complete_cost input.csharp p input.a input.b raw rounds cap tables wordWidth
    simp only [compute,budget,valid,↓reduceDIte,Nat.add_zero]
    omega

theorem accepted_completes (input : Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (accepted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted=true)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    ∃ value, (compute (p := p) input raw rounds cap tables).result=.ok value ∧
      value.1=(Nat.card (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) := by
  have valid : Valid (p := p) input := ((SEAObservationEntryWork.accepted_iff _ _ _ _ _ _ _ _).mp accepted).1
  simpa only [compute,Valid,valid,↓reduceDIte,configuration] using
    SEAControllerGeneratedEntry.accepted_completes (configuration input valid) raw rounds cap tables accepted
      (CurveCounterEntryDomains.selector_room input.csharp p raw supported)

omit [Fact (Nat.Prime p)] in
theorem accepted_matching_domain (input : Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (accepted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted=true)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    input.csharp=true → 0≤SEAObservationEntryWork.matchingValue p raw ∧
      SEAObservationEntryWork.matchingValue p raw≤2147483647 :=
  CurveCounterEntryDomains.accepted_matching_domain input.csharp p input.a input.b raw rounds cap tables supported accepted

end Cryptopals.SEAOriginalGeneratedEntry
