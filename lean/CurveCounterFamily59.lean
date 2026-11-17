import CurveCountFailure59
import PublishedCurveOrdersCertified

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CurveCounterFamily59

def field : Nat := 233970423115425145524320034830162017933
instance : Fact field.Prime := ⟨PrattField.published_field_prime_literal⟩

def coefficient (label : Nat) : Int := if label = 210 then 210 else if label = 504 then 504 else 727
def labels : List Nat := [210, 504, 727]

def input (template : SEAOriginalGeneratedEntry.Input) (label : Nat) : SEAOriginalGeneratedEntry.Input :=
  { template with a := -95051, b := coefficient label }

theorem supported (template : SEAOriginalGeneratedEntry.Input) (label : Nat) :
    CurveCounterEntryDomains.Supported (input template label).csharp field none := by
  intro _
  refine ⟨by decide +kernel, fun _ => by decide +kernel, ?_⟩
  intro value impossible
  cases impossible

theorem admitted (template : SEAOriginalGeneratedEntry.Input) (label : Nat) :
    SchoofCurveGuardWork.accepts field (input template label).a (input template label).b = true := by
  change SchoofCurveGuardWork.accepts field (-95051) (coefficient label) = true
  by_cases first : label = 210
  · simp only [coefficient, ite_eq_left first]
    decide +kernel
  · by_cases second : label = 504
    · simp only [coefficient, ite_eq_right first, ite_eq_left second]
      decide +kernel
    · simp only [coefficient, ite_eq_right first, ite_eq_right second]
      decide +kernel

noncomputable def report (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (label rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) : CurveCountReadout59.Report :=
  if accelerated then CurveCountReadout59.sea (input template label) none (supported template label) rounds cap tables
  else CurveCountReadout59.classical (CurveCountReadout59.seaFallbackInput (p := field) (input template label))
    (CurveCountReadout59.sea_supported (input template label) none (supported template label)) rounds cap tables

attribute [local irreducible] CurveCountReadout59.sea CurveCountReadout59.classical

theorem report_result (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (label rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    (report accelerated template label rounds cap tables).result = some (Nat.card
      (AffinePointArithmetic.curve (-95051 : ZMod field) (coefficient label : ZMod field)).Point : Int) := by
  unfold report
  split
  · exact CurveCountReadout59.sea_result _ _ _ _ _ _ (admitted template label)
  · exact CurveCountReadout59.classical_result _ _ _ _ _ (admitted template label)

noncomputable def count (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (label rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) : Nat :=
  ((report accelerated template label rounds cap tables).result.map Int.toNat).getD 0

theorem count_result (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (label rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    count accelerated template label rounds cap tables = Nat.card
      (AffinePointArithmetic.curve (-95051 : ZMod field) (coefficient label : ZMod field)).Point := by
  rw [count, report_result]
  simp only [Option.map_some, Int.toNat_natCast, Option.getD_some]

/-- Neither caller-supplied cardinalities nor cached reference counts enter
this program. Each label executes the selected complete manual counter. -/
noncomputable def counts (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables) : List (Nat × Nat) :=
  labels.map fun label => (label, count accelerated template label rounds cap (tables label))

theorem counts_result (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables) :
    counts accelerated template rounds cap tables =
      [(210,233970423115425145550826547352470124412),
       (504,233970423115425145544350131142039591210),
       (727,233970423115425145545378039958152057148)] := by
  simp only [counts, labels, List.map_cons, List.map_nil, count_result]
  have certified := PublishedCurveOrdersCertified.all_published_orders
  change _ ∧ _ ∧ _ ∧ _ ∧ _ at certified
  change [(210, Nat.card (ConcreteCurve.curve 210).Point),
    (504, Nat.card (ConcreteCurve.curve 504).Point),
    (727, Nat.card (ConcreteCurve.curve 727).Point)] = _
  rw [certified.2.1, certified.2.2.1, certified.2.2.2.1]

noncomputable def budget (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (label rounds cap : Nat) : Nat :=
  if accelerated then SEAOriginalGeneratedEntry.budget (p := field) (input template label) none rounds cap +
    CurveCountReadout59.fallbackBudget (CurveCountReadout59.seaFallbackInput (input template label))
      (CurveCountReadout59.sea_supported (input template label) none (supported template label)) + 1
  else
    let original := CurveCountReadout59.seaFallbackInput (p := field) (input template label)
    let fits := CurveCountReadout59.sea_supported (input template label) none (supported template label)
    SchoofOriginalGeneratedEntry.budget original fits rounds cap + CurveCountReadout59.fallbackBudget original fits + 1

theorem report_work (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (label rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (width : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (field - 3)) :
    (report accelerated template label rounds cap tables).work +
      (report accelerated template label rounds cap tables).retained ≤ budget accelerated template label rounds cap := by
  unfold report budget
  split
  · exact CurveCountReadout59.sea_work _ _ _ _ _ _ width
  · exact CurveCountReadout59.classical_work _ _ _ _ _ width

theorem family_work (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables)
    (width : ∀ label ∈ labels, ∀ round index, (tables label round index).length = SEAEntrySamplerWork.width (field - 3)) :
    (labels.map (fun label => (report accelerated template label rounds cap (tables label)).work +
      (report accelerated template label rounds cap (tables label)).retained)).sum ≤
      (labels.map (fun label => budget accelerated template label rounds cap)).sum := by
  simp only [labels, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
  have first := report_work accelerated template 210 rounds cap (tables 210) (width 210 (by decide))
  have second := report_work accelerated template 504 rounds cap (tables 504) (width 504 (by decide))
  have third := report_work accelerated template 727 rounds cap (tables 727) (width 727 (by decide))
  omega

end Cryptopals.CurveCounterFamily59
