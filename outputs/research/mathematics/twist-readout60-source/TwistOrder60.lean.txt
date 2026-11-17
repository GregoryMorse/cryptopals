import CurveCountFailure59
import PublishedCurveOrdersCertified
import ConcreteChallenge60TwistCount
import TwistParameters60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistOrder60
open TwistParameters60 (field)

def input (template : SEAOriginalGeneratedEntry.Input) : SEAOriginalGeneratedEntry.Input :=
  { template with a := -95051, b := 11279326 }

theorem supported (template : SEAOriginalGeneratedEntry.Input) :
    CurveCounterEntryDomains.Supported (input template).csharp field none := by
  intro _
  refine ⟨by decide +kernel, fun _ => by decide +kernel, ?_⟩
  intro value impossible
  cases impossible

theorem admitted (template : SEAOriginalGeneratedEntry.Input) :
    SchoofCurveGuardWork.accepts field (input template).a (input template).b = true := by
  change SchoofCurveGuardWork.accepts field (-95051) 11279326 = true
  decide +kernel

/-- The actual original curve is counted. This does not call the alternate
curve-label mapper from challenge 59. -/
noncomputable def baseReport (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) : CurveCountReadout59.Report :=
  if accelerated then CurveCountReadout59.sea (input template) none (supported template) rounds cap tables
  else CurveCountReadout59.classical (CurveCountReadout59.seaFallbackInput (p := field) (input template))
    (CurveCountReadout59.sea_supported (input template) none (supported template)) rounds cap tables

attribute [local irreducible] CurveCountReadout59.sea CurveCountReadout59.classical

theorem report_result (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    (baseReport accelerated template rounds cap tables).result = some (Nat.card (ConcreteCurve.curve 11279326).Point : Int) := by
  unfold baseReport
  split
  · exact CurveCountReadout59.sea_result _ _ _ _ _ _ (admitted template)
  · exact CurveCountReadout59.classical_result _ _ _ _ _ (admitted template)

noncomputable def baseCount (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) : Nat :=
  ((baseReport accelerated template rounds cap tables).result.map Int.toNat).getD 0

noncomputable def twistCount (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) : Nat :=
  2 * field + 2 - baseCount accelerated template rounds cap tables

theorem base_count_result (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    baseCount accelerated template rounds cap tables = Nat.card (ConcreteCurve.curve 11279326).Point := by
  rw [baseCount, report_result]
  simp only [Option.map_some, Int.toNat_natCast, Option.getD_some]

theorem twist_count_result (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    twistCount accelerated template rounds cap tables = Nat.card
      (QuadraticTwistCount.shortCurve ((-95051 : ConcreteCurve.F) * 2^2) ((11279326 : ConcreteCurve.F) * 2^3)).Point := by
  rw [twistCount, base_count_result]
  have paired := ConcreteChallenge60TwistCount.actual_curve_and_twist_order_sum
  change Nat.card (ConcreteCurve.curve 11279326).Point + _ = 2*field+2 at paired
  omega

theorem computed_published_counts (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    baseCount accelerated template rounds cap tables = 233970423115425145498902418297807005944 ∧
      twistCount accelerated template rounds cap tables = 233970423115425145549737651362517029924 := by
  rw [base_count_result, twist_count_result]
  have certified := PublishedCurveOrdersCertified.all_published_orders
  exact ⟨certified.1, certified.2.2.2.2⟩

noncomputable def budget (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input) (rounds cap : Nat) : Nat :=
  if accelerated then SEAOriginalGeneratedEntry.budget (p := field) (input template) none rounds cap +
    CurveCountReadout59.fallbackBudget (CurveCountReadout59.seaFallbackInput (input template))
      (CurveCountReadout59.sea_supported (input template) none (supported template)) + 1
  else
    let original := CurveCountReadout59.seaFallbackInput (p := field) (input template)
    let fits := CurveCountReadout59.sea_supported (input template) none (supported template)
    SchoofOriginalGeneratedEntry.budget original fits rounds cap + CurveCountReadout59.fallbackBudget original fits + 1

theorem base_count_work (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (width : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (field - 3)) :
    (baseReport accelerated template rounds cap tables).work +
      (baseReport accelerated template rounds cap tables).retained ≤ budget accelerated template rounds cap := by
  unfold baseReport budget
  split
  · exact CurveCountReadout59.sea_work _ _ _ _ _ _ width
  · exact CurveCountReadout59.classical_work _ _ _ _ _ width

end Cryptopals.TwistOrder60
